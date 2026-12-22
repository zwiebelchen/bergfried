# Builds bergfried-icapd with cargo (package "rust"), linked statically against
# the unmodified crates pinned in Cargo.lock.
# Works with BSD make (package build) and GNU make (tests).

CARGO?=		cargo
PROG=		bergfried-icapd

all:
	${CARGO} build --release --locked

install: all
	mkdir -p ${DESTDIR}/usr/local/sbin
	install -m 0555 target/release/${PROG} ${DESTDIR}/usr/local/sbin/${PROG}

plist:
	@echo /usr/local/sbin/${PROG}

clean:
	rm -rf target

.PHONY: all install plist clean
