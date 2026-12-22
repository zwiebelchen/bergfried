# Builds bergfried-wafd with Go (package "go"), statically linked against the
# unmodified modules pinned in go.sum.
# Works with BSD make (package build) and GNU make (tests).

GO?=		go
PROG=		bergfried-wafd

all:
	CGO_ENABLED=0 ${GO} build -buildvcs=false -trimpath -ldflags "-s -w" -o ${PROG} .

install: all
	mkdir -p ${DESTDIR}/usr/local/sbin
	install -m 0555 ${PROG} ${DESTDIR}/usr/local/sbin/${PROG}

plist:
	@echo /usr/local/sbin/${PROG}

clean:
	rm -f ${PROG}

.PHONY: all install plist clean
