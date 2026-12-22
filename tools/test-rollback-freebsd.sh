#!/bin/sh
# Going back to an earlier version, as described in the manual, and normal updates afterwards (CI, FreeBSD)
set -e
SCRIPT=$(dirname "$0")/../security/bergfried/src/sbin/bergfried-rollback
DIR=$(mktemp -d); NAME=os-bergfried-rollbacktest
package() { # folder, version
	mkdir -p "${DIR}/$1/All" "${DIR}/m"
	cat > "${DIR}/m/+MANIFEST" <<-EOF
	name: "${NAME}"
	version: "$2"
	origin: "opnsense/${NAME}"
	comment: "test"
	desc: "test"
	maintainer: "nobody@example.org"
	www: "https://example.org"
	prefix: "/usr/local"
	EOF
	pkg create -M "${DIR}/m/+MANIFEST" -o "${DIR}/$1/All"
	pkg repo "${DIR}/$1" > /dev/null
}
mkdir -p "${DIR}/conf"
printf 'bergfried: {\n  url: "file://%s/repo",\n  enabled: yes\n}\n' "${DIR}" > "${DIR}/conf/bergfried.conf"
export BERGFRIED_REPO_CONF="${DIR}/conf/bergfried.conf"
PKG="pkg -o REPOS_DIR=${DIR}/conf"
is() { V=$(pkg query %v ${NAME}); echo "== $1: ${V}"; test "${V}" = "$2"; }
package previous 0.8; package previous 0.9; package repo 0.10
${PKG} update -f > /dev/null
${PKG} install -y ${NAME} > /dev/null; is "installed" 0.10
sh "${SCRIPT}" | tee "${DIR}/list"; grep -qx "${NAME}-0.8" "${DIR}/list"; grep -qx "${NAME}-0.9" "${DIR}/list"
sh "${SCRIPT}" ${NAME}-0.9; is "taken back" 0.9
sh "${SCRIPT}" ${NAME}-0.8; is "one more" 0.8
${PKG} update -f > /dev/null
${PKG} upgrade -y || true; is "locked" 0.8
pkg unlock -y ${NAME}
${PKG} upgrade -y; is "updated again" 0.10
rm "${DIR}"/repo/All/*; package repo 0.11
${PKG} update -f > /dev/null; ${PKG} upgrade -y; is "the next update" 0.11
if sh "${SCRIPT}" ${NAME}; then exit 1; fi
pkg delete -y ${NAME} > /dev/null
pkg update -f > /dev/null
rm -rf "${DIR}"
echo "OK rollback"
