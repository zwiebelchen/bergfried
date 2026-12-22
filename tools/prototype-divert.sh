#!/bin/sh
# Prototype: pf hands packets to a daemon before the rules of the administrator decide (CI, FreeBSD).
# client jail - firewall (host) - server jail
cd "$(dirname "$0")" || exit 1
# OPNsense accepts by default as well, its rules are only for the shaper
kenv net.inet.ip.fw.default_to_accept=1 > /dev/null
kldload -n pf ipfw ipdivert if_epair 2>&1
sysctl net.inet.ip.fw.default_to_accept net.inet.ip.forwarding=1
cc -O2 -Wall -o /tmp/divert prototype-divert.c || exit 1
for N in 1 2; do
	P=$(ifconfig epair create); eval "E${N}=\${P%a}"
done
ifconfig ${E1}a 10.1.0.1/24 up; ifconfig ${E2}a 10.2.0.1/24 up
jail -c name=client vnet persist vnet.interface=${E1}b
jail -c name=server vnet persist vnet.interface=${E2}b
jexec client ifconfig ${E1}b 10.1.0.2/24 up; jexec client route add default 10.1.0.1
jexec server ifconfig ${E2}b 10.2.0.2/24 up; jexec server route add default 10.2.0.1
jexec server iperf3 -s -D > /dev/null
(cd /tmp && echo hello > page && jexec server python3 -m http.server 8080 --directory /tmp > /dev/null 2>&1 &)
pfctl -e 2>&1; sleep 2
get() { jexec client timeout 6 fetch -T 4 -q -o - "http://10.2.0.2:8080/$1" 2>&1 | tail -1; }
speed() { jexec client timeout 15 iperf3 -c 10.2.0.2 -t 5 -f m $1 | tail -5 | awk '/receiver/ {print $(NF-2), $(NF-1)}'; }
rules() { printf '%s\n' "$@" > /tmp/pf.conf; pfctl -F all -f /tmp/pf.conf 2>&1 | grep -v cleared; pfctl -sr; }
IN="in on ${E1}a inet proto tcp from 10.1.0.0/24 to any"

echo "=== without divert"; rules "pass all"
echo "page: $(get page)"; echo "speed: $(speed)"; echo "4 connections: $(speed '-P 4')"

listen() { /tmp/divert 8001 "$@" > /tmp/divert.log & sleep 1; }
gone() { pkill -x divert; sleep 1; cat /tmp/divert.log; }
hits() { ipfw show | head -4; }
CLIENTS="10.1.0.0/24"

echo; echo "=== ipfw, every packet"
rules "pass all"; pfilctl heads
ipfw add 100 divert 8001 tcp from ${CLIENTS} to any in recv ${E1}a
ipfw add 110 divert 8001 tcp from any to ${CLIENTS} out xmit ${E1}a
echo "no listener, page: $(get page)"
listen forbidden
echo "listener, page: $(get page)"; T=$(date +%s); echo "forbidden: $(get forbidden)"; echo "after $(($(date +%s) - T)) s"
echo "speed: $(speed)"; echo "4 connections: $(speed '-P 4')"; echo "download: $(speed -R)"
jexec client iperf3 -c 10.2.0.2 -t 12 -i 1 -f m > /tmp/iperf.log 2>&1 &
sleep 3; pkill -9 -x divert; sleep 2; listen forbidden; sleep 8
echo "daemon gone for 2 seconds during a transfer:"; awk '/sec/ {print $3, $7, $8}' /tmp/iperf.log | head -13
gone; hits
listen; rules "block ${IN} port 8080" "pass all"
echo "rule of the administrator blocks, page: $(get page)"; gone; rules "pass all"

echo; echo "=== ipfw, decided connections skip the daemon"
ipfw -q flush
ipfw table decided create type flow:src-ip,proto,src-port,dst-ip,dst-port
ipfw add 90 skipto 200 tcp from any to any flow 'table(decided)'
ipfw add 100 divert 8001 tcp from ${CLIENTS} to any in recv ${E1}a
ipfw add 110 divert 8001 tcp from any to ${CLIENTS} out xmit ${E1}a
ipfw add 200 allow ip from any to any
listen
jexec client iperf3 -c 10.2.0.2 -t 8 -i 1 -f m --cport 40000 > /tmp/iperf.log 2>&1 &
sleep 3
time ipfw table decided add 10.1.0.2,6,40000,10.2.0.2,5201
time ipfw table decided add 10.2.0.2,6,5201,10.1.0.2,40000
sleep 7; awk '/sec/ {print $3, $7, $8}' /tmp/iperf.log | head -9
gone; hits
jail -r client; jail -r server
