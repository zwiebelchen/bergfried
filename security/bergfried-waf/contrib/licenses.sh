#!/bin/sh
# licences of everything that is compiled into bergfried-wafd
GO=${1:-go}
"${GO}" list -deps -f '{{with .Module}}{{if .Version}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' . | sort -u | while read -r NAME VERSION DIR; do
	echo "===== ${NAME} ${VERSION}"
	cat "${DIR}"/LICENSE* "${DIR}"/COPYING* "${DIR}"/NOTICE* 2> /dev/null
	echo
done
