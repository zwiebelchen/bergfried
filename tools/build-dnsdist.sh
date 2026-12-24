#!/bin/sh
#
# Build dnsdist (DoQ, DoH3, DoH, DoT) for OPNsense from the unmodified port
# of the OPNsense ports tree, on FreeBSD 15.1 (CI VM or a build machine, not
# on the firewall). Libraries are taken from the OPNsense package set, so
# dnsdist links exactly what OPNsense ships; libraries OPNsense does not
# ship (e.g. quiche, re2) are packaged alongside.
#
#   tools/build-dnsdist.sh <output directory>
#
# Writes dnsdist-*.pkg and the extra library packages to the output directory.

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$1
[ -n "${OUT}" ] || { echo "usage: $0 <output directory>" >&2; exit 2; }
mkdir -p "${OUT}"
OUT=$(cd "${OUT}" && pwd)
. "${ROOT}/tools/dnsdist.conf"

# 1. OPNsense package set as preferred source, FreeBSD packages for the rest
mkdir -p /usr/local/etc/pkg/repos /usr/local/etc/pkg/fingerprints/OPNsense
rm -rf /usr/local/etc/pkg/fingerprints/OPNsense/trusted /usr/local/etc/pkg/fingerprints/OPNsense/revoked
cp -R "${ROOT}/tools/opnsense-keys/trusted" "${ROOT}/tools/opnsense-keys/revoked" \
    /usr/local/etc/pkg/fingerprints/OPNsense/
cat > /usr/local/etc/pkg/repos/OPNsense.conf <<CONF
OPNsense: {
  url: "${OPNSENSE_PKGSITE}/\${ABI}/${OPNSENSE_ABI}/latest",
  signature_type: "fingerprints",
  fingerprints: "/usr/local/etc/pkg/fingerprints/OPNsense",
  priority: 11,
  enabled: yes
}
CONF
# keep the pkg of the build machine (OPNsense ships an older one)
pkg lock -y pkg
pkg update -f

# 2. ports tree at the pinned commit
PORTSDIR=/usr/ports
if [ ! -f "${PORTSDIR}/dns/dnsdist/Makefile" ]; then
	rm -rf "${PORTSDIR}"
	mkdir -p "${PORTSDIR}"
	git -C "${PORTSDIR}" init -q
	git -C "${PORTSDIR}" fetch -q --depth 1 "${PORTS_REPO}" "${PORTS_COMMIT}"
	git -C "${PORTSDIR}" checkout -q FETCH_HEAD
fi

# 3. build settings as in OPNsense; only OpenSSL, no unused key-value stores
cat > /etc/make.conf <<CONF
DEFAULT_VERSIONS=	${DEFAULT_VERSIONS}
OPTIONS_UNSET=		DOCS EXAMPLES NLS X11
dns_dnsdist_SET=	OPENSSL LUA
dns_dnsdist_UNSET=	GNUTLS CDB LMDB LMDB0 DNSTAP SNMP
BATCH=			yes
WRKDIRPREFIX=		/usr/obj
ALLOW_UNSUPPORTED_SYSTEM=	yes
CONF

# quiche from the ports tree with a fix of its authors that this version does not have yet: without it nothing can be sent
# after the handshake (tools/patches/quiche-mutable-key.patch)
QUICHE="${PORTSDIR}/net/quiche"
if [ "$(make -C "${QUICHE}" -V DISTVERSION)" = "0.24.5" ]; then
	mkdir -p "${QUICHE}/files"
	cp "${ROOT}/tools/patches/quiche-mutable-key.patch" "${QUICHE}/files/patch-mutable-key"
	# newer than the package without the fix, so that firewalls take it
	sed -i '' -e 's/^PORTREVISION=.*/PORTREVISION=	100/' "${QUICHE}/Makefile"
	# LLVM is only needed to build it, no library of it is used: firewalls must not install hundreds of megabytes for this
	sed -i '' -e 's/llvm:build,lib/llvm:build/' "${QUICHE}/Makefile"
else
	echo ">>> quiche is another version, is the fix still needed?"
fi
for ORIGIN in $(make -C "${QUICHE}" missing); do
	pkg install -y -A "${ORIGIN}" || echo ">>> ${ORIGIN}: no package, built from source"
done
make -C "${QUICHE}" clean install
if pkg query '%dn' quiche | grep -q llvm; then echo "quiche still depends on LLVM" >&2; exit 1; fi

cd "${PORTSDIR}/dns/dnsdist"
# binary packages where available; the rest (e.g. Python helpers in the
# flavour of OPNsense) is built from the same ports tree by "make package"
# one by one: "make install-missing-packages" installs nothing if one is missing
for ORIGIN in $(make missing); do
	pkg install -y -A "${ORIGIN}" || echo ">>> ${ORIGIN}: no package, built from source"
done
make clean package
cp "$(make -V WRKDIR)"/pkg/dnsdist-*.pkg "${OUT}/"

# 4. runtime libraries OPNsense does not ship go into the repository as well
pkg add -f "${OUT}"/dnsdist-*.pkg
SEEN=" "
TODO=$(pkg query '%dn' dnsdist)
while [ -n "${TODO}" ]; do
	NEXT=""
	for DEP in ${TODO}; do
		case "${SEEN}" in *" ${DEP} "*) continue ;; esac
		SEEN="${SEEN}${DEP} "
		if [ -n "$(pkg rquery -r OPNsense '%n' "${DEP}" 2>/dev/null)" ]; then
			echo ">>> ${DEP}: from OPNsense"
			continue
		fi
		echo ">>> ${DEP}: packaged with dnsdist"
		pkg create -o "${OUT}" "${DEP}"
		NEXT="${NEXT} $(pkg query '%dn' "${DEP}")"
	done
	TODO=${NEXT}
done

# 5. smoke test: the binary runs and has every protocol
/usr/local/sbin/dnsdist --version
/usr/local/sbin/dnsdist --version | grep -q 'dns-over-quic' || { echo "dnsdist without DoQ" >&2; exit 1; }
/usr/local/sbin/dnsdist --version | grep -q 'dns-over-http3' || { echo "dnsdist without DoH3" >&2; exit 1; }
# quiche itself: a page from its own server, that needs packets after the handshake
QTMP=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${QTMP}/key" -out "${QTMP}/crt" -days 1 -subj /CN=localhost 2>/dev/null
echo quiche-works > "${QTMP}/x"
quiche-server --listen 127.0.0.1:4433 --cert "${QTMP}/crt" --key "${QTMP}/key" --root "${QTMP}" > /dev/null 2>&1 &
QPID=$!
sleep 2
timeout 10 quiche-client --no-verify https://127.0.0.1:4433/x > "${QTMP}/out" 2>&1 || true
kill "${QPID}"
grep -q quiche-works "${QTMP}/out" || { echo "quiche can not send:" >&2; tail -5 "${QTMP}/out" >&2; exit 1; }
rm -rf "${QTMP}"
# DoQ and DoH3 listeners as os-bergfried-dnsdist writes them
TMP=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${TMP}/key" -out "${TMP}/crt" -days 1 -subj /CN=test 2>/dev/null
cat > "${TMP}/dnsdist.conf" <<CONF
setLocal("127.0.0.1:5356")
newServer({address="127.0.0.1:5354", name="unbound", useProxyProtocol=true, healthCheckMode="up"})
addLocal("127.0.0.1:5357")
addAction(QTypeRule(65), RCodeAction(DNSRCode.NOERROR))
addDOQLocal("127.0.0.1:5358", "${TMP}/crt", "${TMP}/key")
addDOH3Local("127.0.0.1:5359", "${TMP}/crt", "${TMP}/key")
CONF
/usr/local/sbin/dnsdist --check-config -C "${TMP}/dnsdist.conf"
rm -rf "${TMP}"
ls -l "${OUT}"
