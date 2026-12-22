#!/bin/sh
#
# Build Bergfried packages with the unmodified opnsense/plugins build system.
# Run on OPNsense or FreeBSD (needs git, make, pkg).
#
#   tools/build.sh [--install] [category/name ...]
#
# Without arguments all Bergfried packages are built. --install runs
# "make upgrade" instead, which builds and installs the package locally
# (only do this on a test firewall).

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${BERGFRIED_WORK:-${ROOT}/work}
# build against the branch matching the running OPNsense (e.g. stable/26.7)
if [ -z "${OPNSENSE_BRANCH}" ] && [ -x /usr/local/sbin/opnsense-version ]; then
	OPNSENSE_BRANCH=stable/$(/usr/local/sbin/opnsense-version -a)
fi
BRANCH=${OPNSENSE_BRANCH:-stable/26.7}
TARGET=package

if [ "$1" = "--install" ]; then
	TARGET=upgrade
	shift
fi

PLUGINS=$*
if [ -z "${PLUGINS}" ]; then
	PLUGINS=$(cd "${ROOT}" && ls -d security/* net/* dns/* 2>/dev/null || true)
fi

mkdir -p "${WORK}" "${WORK}/packages"

for REPO in plugins core; do
	if [ -d "${WORK}/${REPO}/.git" ]; then
		git -C "${WORK}/${REPO}" fetch --depth 1 origin "${BRANCH}"
		git -C "${WORK}/${REPO}" reset --hard FETCH_HEAD
	else
		git clone --depth 1 --branch "${BRANCH}" \
		    "https://github.com/opnsense/${REPO}" "${WORK}/${REPO}"
	fi
done

# os-bergfried-dpi links nDPI statically: build the pinned version once
case " ${PLUGINS} " in
*bergfried-dpi*)
	if [ -z "${NDPI_PREFIX}" ]; then
		NDPI_PREFIX=$(sh "${ROOT}/tools/build-ndpi.sh" "${WORK}")
	fi
	export NDPI_PREFIX
	;;
esac

# Without the OPNsense repository (CI): empty packages with the right name,
# version and origin, so that pkg can record the dependency
register_deps()
{
	for DEP in $(make -C "$1" -V PLUGIN_DEPENDS); do
		if pkg info -e "${DEP}"; then
			continue
		fi
		SOURCE=$(ls -d "${ROOT}"/*/"${DEP#os-}" "${WORK}"/plugins/*/"${DEP#os-}" 2>/dev/null | head -1)
		if [ -z "${SOURCE}" ]; then
			echo ">>> Unknown dependency ${DEP}" >&2
			exit 1
		fi
		VERSION=$(sed -n 's/^PLUGIN_VERSION=[[:space:]]*//p' "${SOURCE}/Makefile")
		REVISION=$(sed -n 's/^PLUGIN_REVISION=[[:space:]]*//p' "${SOURCE}/Makefile")
		STUB=$(mktemp -d)
		cat > "${STUB}/+MANIFEST" <<-EOF
		name: "${DEP}"
		version: "${VERSION}${REVISION:+_${REVISION}}"
		origin: "opnsense/${DEP}"
		comment: "stand-in for the build"
		desc: "stand-in for the build"
		maintainer: "nobody@example.org"
		www: "https://example.org"
		prefix: "/usr/local"
		EOF
		pkg create -M "${STUB}/+MANIFEST" -o "${STUB}"
		pkg add "${STUB}"/*.pkg
		rm -rf "${STUB}"
	done
}

for PLUGIN in ${PLUGINS}; do
	if [ ! -f "${ROOT}/${PLUGIN}/Makefile" ]; then
		echo ">>> Skipping ${PLUGIN}: no Makefile" >&2
		continue
	fi
	echo ">>> Building ${PLUGIN} (${TARGET})"
	rm -rf "${WORK}/plugins/${PLUGIN}"
	mkdir -p "${WORK}/plugins/${PLUGIN}"
	# copy without tests and local work directories
	(cd "${ROOT}/${PLUGIN}" && tar --exclude ./tests --exclude ./work --exclude ./contrib/bergfried-dpid --exclude ./contrib/target -cf - .) | \
	    (cd "${WORK}/plugins/${PLUGIN}" && tar -xf -)
	if [ -n "${BERGFRIED_REGISTER_DEPS}" ]; then
		register_deps "${WORK}/plugins/${PLUGIN}"
	fi
	make -C "${WORK}/plugins/${PLUGIN}" ${TARGET}
	if [ "${TARGET}" = "package" ]; then
		cp "${WORK}/plugins/${PLUGIN}"/work/pkg/*.pkg "${WORK}/packages/"
	fi
done

if [ "${TARGET}" = "package" ]; then
	echo ">>> Packages in ${WORK}/packages:"
	ls -1 "${WORK}/packages"
fi
