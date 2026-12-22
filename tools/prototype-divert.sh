#!/bin/sh
# Prototype: pf hands packets to a daemon before the rules of the administrator decide (CI, FreeBSD).
# client jail - firewall (host) - server jail
cd "$(dirname "$0")" || exit 1
kldload -n pf ipdivert if_epair ipfw 2>&1
sysctl net.inet.ip.fw.default_to_accept net.inet.ip.fw.enable=0 net.inet.ip.forwarding=1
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
get() { jexec client fetch -T 4 -q -o - "http://10.2.0.2:8080/$1" 2>&1 | tail -1; }
speed() { jexec client iperf3 -c 10.2.0.2 -t 5 -f m $1 | awk '/receiver/ {print $7, $8}'; }
rules() { printf '%s\n' "$@" > /tmp/pf.conf; pfctl -F all -f /tmp/pf.conf 2>&1 | grep -v cleared; pfctl -sr; }
IN="in on ${E1}a inet proto tcp from 10.1.0.0/24 to any"

echo "=== without divert"; rules "pass all"
echo "page: $(get page)"; echo "speed: $(speed)"; echo "4 connections: $(speed '-P 4')"

for WAY in match pass; do
	echo; echo "=== ${WAY} with divert-to"
	if [ ${WAY} = match ]; then
		rules "match ${IN} divert-to 127.0.0.1 port 8001" "pass all"
	else
		rules "pass quick ${IN} divert-to 127.0.0.1 port 8001 keep state" "pass all"
	fi
	echo "no listener, page: $(get page)"
	pfctl -k 10.1.0.2 > /dev/null 2>&1
	/tmp/divert 8001 forbidden > /tmp/divert.log & sleep 1
	echo "listener, page: $(get page)"
	echo "listener, forbidden word in the request: $(get forbidden)"
	echo "speed: $(speed)"; echo "4 connections: $(speed '-P 4')"
	jexec client iperf3 -c 10.2.0.2 -t 12 -i 1 -f m > /tmp/iperf.log 2>&1 &
	sleep 3; pkill -9 -x divert; sleep 2; /tmp/divert 8001 forbidden > /tmp/divert2.log & sleep 9
	echo "daemon gone for 2 seconds during a transfer:"; awk '/sec/ {print $3, $7, $8}' /tmp/iperf.log | head -13
	pkill -x divert; sleep 1; cat /tmp/divert2.log
	if [ ${WAY} = match ]; then
		rules "match ${IN} divert-to 127.0.0.1 port 8001" "block ${IN} port 8080" "pass all"
		/tmp/divert 8001 > /dev/null & sleep 1
		echo "rule of the administrator blocks, page: $(get page)"; pkill -x divert
	fi
done

echo; echo "=== ipfw divert, pf as usual"
sysctl net.inet.ip.fw.enable=1 > /dev/null; ipfw -q flush
rules "pass all"
ipfw add 100 divert 8001 tcp from 10.1.0.0/24 to any in recv ${E1}a
ipfw add 110 divert 8001 tcp from any to 10.1.0.0/24 out xmit ${E1}a
ipfw add 65000 allow ip from any to any
echo "no listener, page: $(get page)"
/tmp/divert 8001 forbidden > /tmp/divert3.log & sleep 1
echo "listener, page: $(get page)"; echo "forbidden: $(get forbidden)"; echo "speed: $(speed)"
# only the first packets of a connection
ipfw -q flush
ipfw add 100 skipto 200 tcp from 10.1.0.0/24 to any in recv ${E1}a tcpflags syn,!ack
ipfw add 190 allow ip from any to any
ipfw add 200 divert 8001 tcp from any to any
ipfw add 65000 allow ip from any to any
echo "only the first packet, page: $(get page), speed: $(speed)"
rules "block ${IN} port 8080" "pass all"
echo "rule of the administrator blocks, page: $(get page)"
pkill -x divert; sleep 1; cat /tmp/divert3.log
jail -r client; jail -r server
