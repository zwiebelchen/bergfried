#!/bin/sh
# Why does quiche not send anything on FreeBSD ("CryptoFail")? Runs in a VM of the CI.
D=/tmp/q; mkdir -p $D; cd $D
pkg install -y quiche git cmake rust llvm19 pkgconf >/dev/null 2>&1
pkg info -x quiche rust llvm19 | head; uname -a; sysctl hw.model
openssl req -x509 -newkey rsa:2048 -nodes -keyout key -out crt -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
mkdir -p root; echo hello-from-quiche > root/x
try() {
	echo "== $1"; shift
	env "$@" ${SERVER:-quiche-server} --listen 127.0.0.1:4433 --cert crt --key key --root root > log.server 2>&1 & pid=$!
	sleep 1; timeout 8 env "$@" ${CLIENT:-quiche-client} --no-verify https://127.0.0.1:4433/x 2>&1 | strings | tail -2; kill $pid; tail -2 log.server
}
try "package" A=1
try "package, no special instructions" OPENSSL_ia32cap=0:0
try "package, no AVX" OPENSSL_ia32cap=~0x1000000000000000:0
try "package, no VAES and AVX512" "OPENSSL_ia32cap=:~0x20000000000:~0"
echo "== from the sources"
git clone -q --depth 1 --recursive -b 0.24.5 https://github.com/cloudflare/quiche src 2>&1 | tail -2
cd src; git -C quiche/deps/boringssl log -1 --format=%H
export BORING_BSSL_RUST_CPPLIB=c++ LIBCLANG_PATH=/usr/local/llvm19/lib
sed -i '' -e 's,-D_XOPEN_SOURCE=700,,' $(grep -rlF -- '-D_XOPEN_SOURCE=700' quiche/deps/boringssl)
for mode in "" "--release"; do
	cargo build $mode -p quiche_apps > build.log 2>&1 || tail -20 build.log
	kind=debug; [ -n "$mode" ] && kind=release
	cd $D; SERVER=src/target/$kind/quiche-server CLIENT=src/target/$kind/quiche-client try "sources, $kind" A=1; cd src
	timeout 900 cargo test $mode -p quiche --lib crypto packet 2>&1 | grep -E "^test .*FAILED|panicked|test result|error" | head -30
done
