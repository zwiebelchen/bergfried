#!/bin/sh
#
# Build the pinned nDPI version (tools/ndpi.version) as a static library for
# os-bergfried-dpi. Same upstream source as the OPNsense port net/ndpi,
# unmodified. Prints the install prefix to use as NDPI_PREFIX.
#
#   tools/build-ndpi.sh [workdir]
#
# FreeBSD needs: git autoconf automake libtool pkgconf gmake

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${1:-${BERGFRIED_WORK:-${ROOT}/work}}
VERSION=$(cat "${ROOT}/tools/ndpi.version")
SRC=${WORK}/ndpi
PREFIX=${WORK}/ndpi-inst
MAKE_CMD=$(command -v gmake || command -v make)

if [ -f "${PREFIX}/lib/libndpi.a" ] && [ "$(cat "${PREFIX}/.version" 2>/dev/null)" = "${VERSION}" ]; then
	echo "${PREFIX}"
	exit 0
fi

mkdir -p "${WORK}"
if [ ! -d "${SRC}/.git" ]; then
	git clone -q https://github.com/ntop/nDPI "${SRC}" >&2
fi
git -C "${SRC}" fetch -q origin >&2 || true
git -C "${SRC}" checkout -q -f "${VERSION}" >&2

(
	cd "${SRC}"
	./autogen.sh
	./configure --prefix="${PREFIX}" --with-only-libndpi --disable-shared
	"${MAKE_CMD}" -j2
	rm -rf "${PREFIX}"
	"${MAKE_CMD}" install
) >&2
echo "${VERSION}" > "${PREFIX}/.version"
echo "${PREFIX}"
