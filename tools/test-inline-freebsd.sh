#!/bin/sh
# bergfried-dpid in the data path, on FreeBSD with the installed files: client jail - firewall (host) - server jail
cd "$(dirname "$0")" || exit 1
W=$(mktemp -d); FAILED=0
kenv net.inet.ip.fw.default_to_accept=1 > /dev/null
kldload -n pf if_epair
sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 > /dev/null
for N in 1 2; do P=$(ifconfig epair create); eval "E${N}=\${P%a}"; done
ifconfig ${E1}a inet 10.1.0.1/24 up; ifconfig ${E2}a inet 10.2.0.1/24 up
ifconfig ${E1}a inet6 fd01::1/64 no_dad; ifconfig ${E2}a inet6 fd02::1/64 no_dad
jail -c name=client vnet persist vnet.interface=${E1}b
jail -c name=server vnet persist vnet.interface=${E2}b
jexec client ifconfig ${E1}b inet 10.1.0.2/24 up; jexec client route -q add default 10.1.0.1
jexec server ifconfig ${E2}b inet 10.2.0.2/24 up; jexec server route -q add default 10.2.0.1
jexec client ifconfig ${E1}b inet6 fd01::2/64 no_dad; jexec client route -q -6 add default fd01::1
jexec server ifconfig ${E2}b inet6 fd02::2/64 no_dad; jexec server route -q -6 add default fd02::1

# one server speaks HTTP, the other one something nobody knows
echo hello > "$W/page"
cat > "$W/echo.py" <<'P'
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
Server(('0.0.0.0', 9000), Echo).serve_forever()
P
cat > "$W/ask.py" <<'P'
# many small questions on one connection: every packet has to come through in both directions
import os, socket, sys
s = socket.create_connection(('10.2.0.2', 9000), 5); s.settimeout(5)
for i in range(int(sys.argv[1])):
    data = os.urandom(900); s.sendall(data); got = b''
    while len(got) < 900:
        part = s.recv(900)
        if not part: sys.exit('closed')
        got += part
    if got != data: sys.exit('changed')
print('ok')
P
(jexec server python3 -m http.server 8080 --bind :: --directory "$W" > /dev/null 2>&1 &)
(jexec server python3 -m http.server 8081 --bind 0.0.0.0 --directory "$W" > /dev/null 2>&1 &)
(jexec server python3 "$W/echo.py" > /dev/null 2>&1 &)
pf() { printf '%s\n' "$@" | pfctl -q -F rules -f -; }
pfctl -q -e; pf "pass all"

worker() { pgrep -P $GUARD bergfried-dpid; }
get() { jexec client timeout 6 fetch -T 4 -q -o - "http://10.2.0.2:8081/page" 2>&1 | tail -1; }
get6() { jexec client timeout 6 fetch -T 4 -q -o - "http://[fd02::2]:8080/page" 2>&1 | tail -1; }
ask() { jexec client timeout 20 python3 "$W/ask.py" "${1:-50}" 2>&1 | tail -1; }
check() { # what, expected (pattern), result
	case "$3" in
	$2) echo "ok      $1: $3";;
	*) echo "FAILED  $1: $3 (expected $2)"; FAILED=1; ipfw show | head -20; tail -5 "$W/log";;
	esac
}
# wait until a command says what is expected, prints the seconds
until_is() { S=$(date +%s); while :; do R=$("$1"); T=$(($(date +%s) - S)); case "$R" in $2) echo "$T s"; return;; esac; [ $T -gt "$3" ] && { echo "never ($R)"; return; }; sleep 0.3; done; }

# the script with which OPNsense puts pf and ipfw in order
HOOKS=/usr/local/opnsense/scripts/shaper/sync_fw_hooks.py
mkdir -p "$(dirname $HOOKS)"
# GitHub sometimes does not answer for a moment
for i in 1 2 3 4 5 6 7 8; do
	fetch -q -o $HOOKS https://raw.githubusercontent.com/opnsense/core/stable/26.7/src/opnsense/scripts/shaper/sync_fw_hooks.py && break
	sleep 15
done
[ -s $HOOKS ] || exit 1
sed -i '' "1s|.*|#!$(which python3)|" $HOOKS; chmod +x $HOOKS

cat > "$W/dpid.conf" <<C
license lgpl
inline 8021
interface ${E1}a
exclude 10.1.0.0/24
exclude fd01::/64
stats $W/stats.json
events $W/events.jsonl
rule bergfried_dpi_0123456789abcdef any http
C
sleep 2
check "without the daemon" hello "$(get)"
check "without the daemon, IPv6" hello "$(get6)"

/usr/local/sbin/bergfried-dpid -d -c "$W/dpid.conf" > "$W/log" 2>&1 &
GUARD=$!
check "blocking starts after" "[0-9] s" "$(until_is get '*reset*' 20)"
check "the inspection has no rights" 28021 "$(ps -o uid= -p $(worker) | tr -d ' ')"
check "and sees an empty directory" "*/var/empty*" "$(procstat -f $(worker) | grep ' root ')"
S=$(date +%s); check "HTTP is cut" "*reset*" "$(get)"; check "at once, seconds" "[01]" "$(($(date +%s) - S))"
check "HTTP over IPv6 is cut" "*reset*" "$(get6)"
check "other traffic passes, every byte" ok "$(ask 2000)"
check "the address of the server stays free (pf tables)" 0 "$(pfctl -s Tables 2>/dev/null | grep -c bergfried)"
check "in the event log" "*\"http\"*" "$(tail -1 "$W/events.jsonl")"
check "ping (not diverted)" "*0.0% packet loss*" "$(jexec client ping -c 2 -t 4 10.2.0.2 | grep loss)"
check "traceroute sees the firewall" "*10.1.0.1*" "$(jexec client traceroute -n -m 2 -w 2 10.2.0.2 2>&1 | grep '^ 1')"

pf "block quick on ${E1}a proto tcp to port 9000" "pass all"
check "a rule of the administrator stays in force" "*timed out*" "$(ask 1)"
pf "pass all"; check "without it again" ok "$(ask 1)"

pfilctl unlink -o ipfw:default inet; pfilctl link -o ipfw:default inet; pfilctl heads | sed -n '/ inet /,/Out.*Out/p' | head -6
check "wrong order of pf and ipfw is put right" "[0-9] s" "$(until_is ask ok 9)"
ipfw -q -f flush
check "the rules are back after a reload of ipfw" "[0-9] s" "$(until_is get '*reset*' 9)"
# what OPNsense loads for its shaper ends with deny
ipfw -q -f flush; ipfw -q add 60000 return via any; ipfw -q add 65533 pass ip from any to any; ipfw -q add 65534 deny all from any to any
check "together with the rules of OPNsense" "[0-9] s" "$(until_is get '*reset*' 9)"
check "and other traffic passes" ok "$(ask)"

pkill -9 -P $GUARD bergfried-dpid
check "worker killed, traffic passes after" "[0-2] s" "$(until_is ask ok 9)"
check "blocks again after" "[0-9] s" "$(until_is get '*reset*' 15)"
kill -STOP $(worker)
check "worker hangs, traffic passes after" "[0-9]* s" "$(until_is ask ok 25)"
check "blocks again after a hang" "[0-9] s" "$(until_is get '*reset*' 15)"
kill -9 $GUARD; sleep 2
check "guard killed, the worker cleans up" hello "$(get)"
check "no process left" "" "$(pgrep bergfried-dpid)"

# without the script of OPNsense the order stays wrong: do not divert at all
mv $HOOKS $HOOKS.off; pfilctl unlink -o ipfw:default inet; pfilctl link -o ipfw:default inet
/usr/local/sbin/bergfried-dpid -d -c "$W/dpid.conf" > "$W/log" 2>&1 &
GUARD=$!; sleep 6
check "wrong order: nothing is diverted" 0 "$(ipfw show | grep -c divert)"
check "wrong order: traffic passes" ok "$(ask)"
kill $GUARD; wait $GUARD; mv $HOOKS.off $HOOKS; chmod +x $HOOKS

/usr/local/sbin/bergfried-dpid -d -c "$W/dpid.conf" > "$W/log" 2>&1 &
GUARD=$!
until_is get '*reset*' 20 > /dev/null
kill $GUARD; wait $GUARD
check "stopped: everything passes" hello "$(get)"
check "stopped: no rule is left" 0 "$(ipfw show | grep -c divert)"

# the same, but this network must not go on without inspection
echo "closed ${E1}a" >> "$W/dpid.conf"
/usr/local/sbin/bergfried-dpid -d -c "$W/dpid.conf" > "$W/log" 2>&1 &
GUARD=$!
check "closed: inspected as before after" "[0-9] s" "$(until_is get '*reset*' 20)"
check "closed: other traffic passes" ok "$(ask)"
kill -STOP $(worker)
# a hang is noticed after eight seconds; from then on neither HTTP nor anything else comes through, and never HTTP
S=$(date +%s); SEEN=; BLOCKED=
while [ $(($(date +%s) - S)) -lt 25 ]; do
	R=$(jexec client timeout 3 fetch -T 2 -q -o - "http://10.2.0.2:8081/page" 2>&1 | tail -1)
	case "$R" in hello) SEEN=1;; esac
	ipfw -q list 2900 2>/dev/null | grep -q deny && BLOCKED=1
	[ -n "$BLOCKED" ] && ! ipfw list 2900 2>/dev/null | grep -q deny && break
	sleep 0.2
done
check "closed: the network was blocked" 1 "$BLOCKED"
check "closed: nothing slipped through" "" "$SEEN"
check "closed: works again after" "[0-9]* s" "$(until_is ask ok 25)"
check "closed: and inspects" "*reset*" "$(get)"
# the worker dies again and again, the settings are read again and again: a new connection every 20 ms, none may come through
cat > "$W/flood.py" <<'P'
import socket, sys, threading, time
seen = []
def one():
    try:
        s = socket.create_connection(('10.2.0.2', 8081), 3); s.settimeout(3)
        s.sendall(b'GET /page HTTP/1.0\r\nHost: 10.2.0.2\r\n\r\n')
        got = b''
        while True:
            part = s.recv(999)
            if not part: break
            got += part
        if b'hello' in got: seen.append(time.time())
    except OSError: pass
end, count = time.time() + float(sys.argv[1]), 0
while time.time() < end:
    threading.Thread(target=one).start(); count += 1; time.sleep(.02)
time.sleep(4)
print('%d came through' % len(seen), 'of many' if count > 200 else 'of only %d' % count)
P
jexec client python3 "$W/flood.py" 34 > "$W/flood" 2>&1 & FLOOD=$!
for i in 1 2 3 4; do sleep 1; pkill -9 -P $GUARD bergfried-dpid; sleep $i; done
for i in 1 2 3 4 5 6 7; do sleep 2; kill -HUP $GUARD; done
wait $FLOOD
check "closed: nothing slips through while it starts again" "0 came through of many" "$(tail -1 "$W/flood")"
check "closed: works after that" "[0-9]* s" "$(until_is ask ok 25)"
check "closed: and inspects after that" "*reset*" "$(get)"
kill $GUARD; wait $GUARD
check "closed, stopped on purpose: everything passes" hello "$(get)"
check "closed: no rule is left" 0 "$(ipfw show | grep -c 'divert\|deny tcp')"

# on a copy: the helper puts the address into the table and kills the connection
grep -v "^inline\|^closed" "$W/dpid.conf" > "$W/copy.conf"
/usr/local/sbin/bergfried-dpid -d -c "$W/copy.conf" > "$W/log" 2>&1 &
GUARD=$!; sleep 4; get > /dev/null; sleep 2
check "copy: the address is in the table" "*10.2.0.2*" "$(pfctl -q -t bergfried_dpi_0123456789abcdef -T show)"
check "copy: the inspection has no rights" 28021 "$(ps -o uid= -p $GUARD | tr -d ' ')"
kill $GUARD; wait $GUARD; sleep 1
check "copy: no process left" "" "$(pgrep bergfried-dpid)"
grep -v "^nDPI\|^Dissector" "$W/log" | tail -3; cat "$W/stats.json" 2>/dev/null | cut -c1-300
jail -r client; jail -r server; pfctl -q -d
ifconfig ${E1}a destroy; ifconfig ${E2}a destroy
exit $FAILED
