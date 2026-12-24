#!/bin/sh
# Why does dnsdist not answer over QUIC on FreeBSD? Runs in a VM of the CI with the packages of the release "deps".
D=/tmp/q; mkdir -p $D/pkg; cd $D
pkg install -y curl jq knot3 >/dev/null 2>&1 || pkg install -y curl jq >/dev/null 2>&1
pkg search -q knot | head
for u in $(curl -s https://api.github.com/repos/zwiebelchen/bergfried/releases/tags/deps | jq -r '.assets[].browser_download_url'); do (cd pkg; curl -sLO "$u"); done
ls pkg
pkg install -y lua54 libsodium libnghttp2 libedit boost-libs re2 quiche >/dev/null 2>&1
for p in pkg/*.pkg; do IGNORE_OSVERSION=yes pkg add -f "$p" 2>&1 | tail -2; done
echo "== libraries"; ldd /usr/local/sbin/dnsdist; ls -l /usr/local/lib/libquiche*; ldd /usr/local/lib/libquiche.so
echo "== crypto symbols quiche offers"; nm -D --defined-only /usr/local/lib/libquiche.so | grep -c . ; nm -D --defined-only /usr/local/lib/libquiche.so | grep -E ' (EVP|AES|CRYPTO|SSL|HKDF|OPENSSL)_' | head -5
echo "== crypto symbols quiche takes from somebody else"; nm -D --undefined-only /usr/local/lib/libquiche.so | grep -vE 'GLIBC|FBSD_' | head -40
echo "== of dnsdist itself"; nm -D --defined-only /usr/local/sbin/dnsdist | grep -E ' (EVP|AES|CRYPTO|HKDF|quiche)_' | head
openssl req -x509 -newkey rsa:2048 -nodes -keyout key -out crt -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
cat > dnsdist.conf <<C
setLocal("127.0.0.1:5356")
newServer({address="8.8.8.8", healthCheckMode="up"})
addAction(QNameRule("local.test."), SpoofAction("10.1.2.3"))
addDOQLocal("127.0.0.1:5358", "$D/crt", "$D/key")
addDOH3Local("127.0.0.1:5359", "$D/crt", "$D/key")
C
query() {
	kdig +quic +timeout=4 +retry=0 @127.0.0.1 -p 5358 "$1" 2>&1 | grep -E "ERROR|WARN|status|IN.*A.*[0-9]" | head -3
	timeout 8 quiche-client --no-verify "https://127.0.0.1:5359/dns-query?dns=$2" 2>&1 | strings | tail -3
}
for how in plain preload static; do
	echo "== dnsdist, $how"
	case $how in
	preload) env LD_PRELOAD=/usr/local/lib/libquiche.so /usr/local/sbin/dnsdist --supervised -C dnsdist.conf > log.$how 2>&1 & ;;
	static) env LD_BIND_NOW=1 /usr/local/sbin/dnsdist --supervised -C dnsdist.conf > log.$how 2>&1 & ;;
	*) /usr/local/sbin/dnsdist --supervised -C dnsdist.conf > log.$how 2>&1 & ;;
	esac
	pid=$!; sleep 3
	echo "-- answered by dnsdist itself"; query local.test AAABAAABAAAAAAAABWxvY2FsBHRlc3QAAAEAAQ
	echo "-- asked elsewhere"; query www.example.com AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB
	kill $pid; wait $pid 2>/dev/null; tail -5 log.$how
done
echo "== quiche alone"
mkdir -p root; echo hello-from-quiche > root/x
quiche-server --listen 127.0.0.1:4433 --cert crt --key key --root root > log.server 2>&1 & pid=$!
sleep 1; timeout 8 quiche-client --no-verify https://127.0.0.1:4433/x 2>&1 | strings | tail -3; kill $pid; tail -5 log.server
