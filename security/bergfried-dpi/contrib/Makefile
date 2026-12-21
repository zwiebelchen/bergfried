# Builds bergfried-dpid, linked statically against nDPI (LGPL-3.0).
# NDPI_PREFIX points to an nDPI installation (include/ndpi, lib/libndpi.a),
# tools/build.sh builds the pinned nDPI version and sets it.
# Works with BSD make (package build) and GNU make (tests).

NDPI_PREFIX?=	/usr/local
CC?=		cc
CFLAGS?=	-O2
WARNINGS=	-Wall -Wextra -Wno-unused-parameter
PROG=		bergfried-dpid

all: ${PROG}

${PROG}: bergfried-dpid.c
	${CC} ${CFLAGS} ${WARNINGS} -I${NDPI_PREFIX}/include -o ${PROG} bergfried-dpid.c \
	    ${NDPI_PREFIX}/lib/libndpi.a -lpcap -lm -lpthread

install: ${PROG}
	mkdir -p ${DESTDIR}/usr/local/sbin
	install -m 0555 ${PROG} ${DESTDIR}/usr/local/sbin/${PROG}

plist:
	@echo /usr/local/sbin/${PROG}

clean:
	rm -f ${PROG}
