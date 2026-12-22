#!/bin/sh
# Going back to an earlier version with pkg, as described in the manual (CI, FreeBSD)
set -e
DIR=$(mktemp -d)
mkdir -p "${DIR}/repo/All" "${DIR}/conf"
for VERSION in 0.9 0.10; do
	mkdir -p "${DIR}/${VERSION}"
	cat > "${DIR}/${VERSION}/+MANIFEST" <<-EOF
	name: "os-bergfried-rollback"
	version: "${VERSION}"
	origin: "opnsense/os-bergfried-rollback"
	comment: "test"
	desc: "test"
	maintainer: "nobody@example.org"
	www: "https://example.org"
	prefix: "/usr/local"
	EOF
	pkg create -M "${DIR}/${VERSION}/+MANIFEST" -o "${DIR}/repo/All"
done
pkg repo "${DIR}/repo"
echo "rollback: { url: \"file://${DIR}/repo\", enabled: yes }" > "${DIR}/conf/rollback.conf"
PKG="pkg -o REPOS_DIR=${DIR}/conf"
version() { pkg query %v os-bergfried-rollback; }
${PKG} update -f
${PKG} install -y os-bergfried-rollback
test "$(version)" = 0.10
${PKG} rquery '%n-%v' os-bergfried-rollback
${PKG} install -y -f os-bergfried-rollback-0.9
test "$(version)" = 0.9
pkg lock -y os-bergfried-rollback
${PKG} upgrade -y || true
test "$(version)" = 0.9
pkg unlock -y os-bergfried-rollback
${PKG} upgrade -y
test "$(version)" = 0.10
pkg delete -y os-bergfried-rollback
pkg update -f > /dev/null
rm -rf "${DIR}"
echo "OK rollback"
