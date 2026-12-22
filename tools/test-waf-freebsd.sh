#!/bin/sh
# Web application firewall on FreeBSD with the installed files: client jail - pf redirection - bergfried-wafd - server jail
cd "$(dirname "$0")" || exit 1
W=$(mktemp -d); FAILED=0
kldload -n pf if_epair
sysctl net.inet.ip.forwarding=1 > /dev/null
for N in 1 2; do P=$(ifconfig epair create); eval "E${N}=\${P%a}"; done
ifconfig ${E1}a inet 198.51.100.1/24 up; ifconfig ${E2}a inet 10.2.0.1/24 up; ifconfig lo0 127.0.0.1/8 up
jail -c name=client vnet persist vnet.interface=${E1}b
jail -c name=server vnet persist vnet.interface=${E2}b
jexec client ifconfig ${E1}b inet 198.51.100.7/24 up
jexec server ifconfig ${E2}b inet 10.2.0.2/24 up; jexec server route -q add default 10.2.0.1
check() { # what, expected (pattern), result
	case "$3" in
	$2) echo "ok      $1: $3";;
	*) echo "FAILED  $1: $3 (expected $2)"; FAILED=1; tail -5 /var/log/messages;;
	esac
}

openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=www.example.com -addext subjectAltName=DNS:www.example.com \
    -keyout "$W/key" -out "$W/crt" 2> /dev/null
cat > "$W/server.py" <<'P'
import http.server, socketserver
class S(socketserver.ThreadingTCPServer): # HTTPServer asks for its own name first, there is no DNS here
    allow_reuse_address = True
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(('from %s for %s\n' % (self.headers['X-Real-IP'], self.headers['Host'])).encode())
    def log_message(self, *a): pass
S(('10.2.0.2', 8080), H).serve_forever()
P
(jexec server python3 "$W/server.py" > /dev/null 2>&1 &)
B64() { openssl base64 -A -in "$1"; }
cat > "$W/config.xml" <<C
<opnsense><cert><refid>w</refid><descr>Web</descr><crt>$(B64 "$W/crt")</crt><prv>$(B64 "$W/key")</prv></cert><OPNsense><BergfriedWaf>
<enabled>1</enabled><interfaces>wan</interfaces><internal/><fail_open>0</fail_open><sites><site uuid="1"><enabled>1</enabled><name>Test</name>
<hosts>www.example.com</hosts><backend>http://10.2.0.2:8080</backend><certificates>w</certificates><mode>block</mode><paranoia>1</paranoia>
<inspect_kb>1024</inspect_kb><verify>0</verify><exceptions/></site></sites></BergfriedWaf></OPNsense></opnsense>
C
# what the plugin file makes of the settings, see test_rules_of_pf
pfctl -q -e
pfctl -q -f - <<R
rdr on ${E1}a inet proto tcp from {any} to {(${E1}a)} port {443} -> 127.0.0.1 port 18443
rdr on ${E1}a inet proto tcp from {any} to {(${E1}a)} port {80} -> 127.0.0.1 port 18080
block in all
pass out all
pass in quick on ${E1}a inet proto tcp from {any} to {127.0.0.1} port {18443} keep state
pass in quick on ${E1}a inet proto tcp from {any} to {127.0.0.1} port {18080} keep state
pass quick on lo0 all
R
export BERGFRIED_WAF_CONFIG="$W/config.xml" BERGFRIED_CONFIGCTL=/usr/bin/true
check "settings applied" "OK 1 sites" "$(python3 /usr/local/opnsense/scripts/bergfried/waf.py apply)"
check "runs without root" "nobody" "$(ps -axo user,comm | awk '$2 ~ /bergfried-wafd/ {print $1}' | sort -u)"
check "keys" "-rw------- root" "$(ls -l /var/db/bergfried-waf/wafd.json | awk '{print $1, $3}')"
ask() { jexec client timeout 10 python3 - "$1" "${2:-https}" <<'P'
import http.client, ssl, socket, sys
s = socket.create_connection(('198.51.100.1', 443 if sys.argv[2] == 'https' else 80), 5)
if sys.argv[2] == 'https':
    s = ssl._create_unverified_context().wrap_socket(s, server_hostname='www.example.com')
c = http.client.HTTPConnection('x'); c.sock = s
c.request('GET', sys.argv[1], headers={'Host': 'www.example.com', 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*'})
r = c.getresponse(); print(r.status, (r.headers.get('Location') or r.read().decode()).strip()[:80])
P
}
check "harmless" "200 from 198.51.100.7 for www.example.com" "$(ask /index.html?q=hello 2>&1 | tail -1)"
check "attack" "403*" "$(ask "/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20" 2>&1 | tail -1)"
check "plain HTTP" "308 https://www.example.com/x" "$(ask /x http 2>&1 | tail -1)"
check "in the event log" '*"src":"198.51.100.7"*"action":"block"*' "$(tail -1 /var/db/bergfried-waf/events.jsonl)"
check "state" '*"active": true*"count": 1*' "$(python3 /usr/local/opnsense/scripts/bergfried/waf.py status)"
pkill -9 bergfried-wafd; sleep 12
check "back after a crash" "200*" "$(ask /index.html 2>&1 | tail -1)"
sed -i '' 's|<enabled>1</enabled><interfaces>|<enabled>0</enabled><interfaces>|' "$W/config.xml"
sed -i '' 's|^<enabled>1</enabled>|<enabled>0</enabled>|' "$W/config.xml"
check "switched off" "OK switched off" "$(python3 /usr/local/opnsense/scripts/bergfried/waf.py apply)"
check "no process, no keys" "" "$(pgrep bergfried-wafd; ls /var/db/bergfried-waf | grep wafd)"
jail -r client; jail -r server; pfctl -q -d; ifconfig ${E1}a destroy; ifconfig ${E2}a destroy
exit $FAILED
