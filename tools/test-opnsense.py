"""
Bergfried on a real OPNsense: starts the official image in QEMU, installs the plugins from the published repository
like an administrator does, opens every page and runs the self test.

    test-opnsense.py <OPNsense nano image, unpacked>        root; needs qemu, pexpect, requests, dnsmasq, dig, curl

    client 192.168.1.50 ---- LAN 192.168.1.1 [OPNsense] WAN, DHCP ---- 11.11.11.1 this computer ---- internet

The client is a network namespace of its own. This computer is also the web server on the internet, with a certificate of
its own CA. Afterwards the protection is switched on part by part, and the client tries whether it really works.
"""
import os
import json
import re
import subprocess
import ssl
import sys
import tempfile
import threading
import time

import pexpect
import requests

import benchmark

requests.packages.urllib3.disable_warnings()
WEB = 'https://192.168.1.1'
PAGES = ['', 'assistant', 'overview', 'report', 'events', 'central', 'tls', 'htmlfilter', 'dlp', 'waf', 'yara', 'misp', 'identity', 'dpi', 'encdns']
STATUS = ['service/status', 'service/overview', 'service/selftest', 'service/report', 'central/status', 'central/searchFirewall', 'htmlfilter/status', 'dlp/status',
          'dlp/searchRule', 'dlp/get', 'waf/status', 'waf/searchSite', 'waf/get', 'tls/status', 'identity/get', 'yara/status', 'misp/status', 'remote/status']
# netmap needs whole packets with checksums
PLAIN = ','.join(x + '=off' for x in ('csum', 'gso', 'guest_csum', 'guest_tso4', 'guest_tso6', 'guest_ecn', 'guest_ufo', 'host_tso4', 'host_tso6', 'host_ecn', 'host_ufo'))
failed = []


def result(name, good, detail=''):
    print('%s  %s%s' % ('ok    ' if good else 'FAILED', name, ': ' + str(detail)[:600] if detail or not good else ''), flush=True)
    if not good:
        failed.append(name)


def sh(command, timeout=120):
    done = subprocess.run(command, shell=True, capture_output=True, text=True, errors='replace', timeout=timeout)
    return done.returncode, (done.stdout + done.stderr).strip()


def client(command, timeout=120):
    return sh('ip netns exec client ' + command, timeout)


def network():
    code, text = sh("""set -e
sysctl -qw net.ipv4.ip_forward=1; sysctl -qw net.bridge.bridge-nf-call-iptables=0 || true
for x in lan wan; do ip link add br-$x type bridge; ip link set br-$x up; ip tuntap add dev tap-$x mode tap; ip link set tap-$x master br-$x up; done
ip addr add 192.168.1.2/24 dev br-lan; ip addr add 11.11.11.1/24 dev br-wan
ip netns add client; ip link add veth-c type veth peer name eth0 netns client; ip link set veth-c master br-lan up
ip netns exec client ip link set lo up; ip netns exec client ip addr add 192.168.1.50/24 dev eth0
ip netns exec client ip link set eth0 up; ip netns exec client ip route add default via 192.168.1.1
mkdir -p /etc/netns/client; echo 'nameserver 192.168.1.1' > /etc/netns/client/resolv.conf
iptables -I FORWARD -j ACCEPT; iptables -t nat -I POSTROUTING -s 11.11.11.0/24 ! -d 11.11.11.0/24 -j MASQUERADE
dnsmasq --interface=br-wan --bind-interfaces --port=0 --dhcp-range=11.11.11.10,11.11.11.10,12h --dhcp-option=6,8.8.8.8""")
    if code:
        sys.exit('network: ' + text)


class Site(benchmark.Handler):
    """ the web server on the internet, and in the namespace of the client the internal one """
    got = []

    def do_GET(self):
        if re.match(r'/\d+$', self.path):
            return super().do_GET()
        body = (b'<!DOCTYPE html><html><head><title>News</title></head><body><h1>Welcome</h1><div class="ad-banner ad_banner adbanner" id="ad_banner">Buy now</div>'
                b'<div id="onetrust-consent-sdk">We value your privacy</div></body></html>') if self.path.startswith('/page') else b'hello from ' + self.path.encode()
        self.reply(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        self.got.append(data)
        self.reply(b'received %d' % len(data))

    def reply(self, body):
        if isinstance(body, int):
            return super().reply(body)
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def servers(folder):
    """ :return: (own CA, certificate, key) in PEM """
    code, text = sh("""cd %s && set -e
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj '/CN=Test CA of the internet' -addext keyUsage=critical,keyCertSign
openssl req -newkey rsa:2048 -nodes -keyout web.key -out web.csr -subj /CN=shop.example.test
printf 'subjectAltName=DNS:shop.example.test,DNS:intern.example.test\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out web.crt""" % folder)
    if code:
        sys.exit('certificates: ' + text)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder + '/web.crt', folder + '/web.key')
    for port in (80, 443):
        server = benchmark.Server(('11.11.11.1', port), Site)
        if port == 443:
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    os.makedirs(folder + '/intern')
    with open(folder + '/intern/index.html', 'w') as handle:
        handle.write('internal application')
    subprocess.Popen(['ip', 'netns', 'exec', 'client', 'python3', '-m', 'http.server', '8000', '-d', folder + '/intern'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return [open('%s/%s' % (folder, x)).read() for x in ('ca.crt', 'web.crt', 'web.key')]


class Firewall:
    def __init__(self, image):
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', image, '-F', 'raw', '/tmp/opnsense.qcow2', '20G'], check=True)
        self.console = pexpect.spawn('qemu-system-x86_64', [
            '-enable-kvm', '-cpu', 'host', '-smp', '4', '-m', '8192', '-nographic', '-drive', 'file=/tmp/opnsense.qcow2,if=virtio',
            '-netdev', 'tap,id=lan,ifname=tap-lan,script=no,downscript=no', '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:00:00:01,' + PLAIN,
            '-netdev', 'tap,id=wan,ifname=tap-wan,script=no,downscript=no', '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:00:00:02,' + PLAIN],
            timeout=600, encoding='utf-8', codec_errors='replace')
        self.console.logfile_read = open('/tmp/console.log', 'w')
        self.web = requests.Session()
        self.web.verify = False
        # the redirect after the login has a body that is longer than announced
        self.web.headers['Connection'] = 'close'

    def login(self):
        self.console.expect('login: ')
        time.sleep(3)
        self.console.sendline('root')
        self.console.expect('assword:')
        self.console.sendline('opnsense')
        self.console.expect('Enter an option: ')
        self.console.sendline('8')
        self.console.expect(r'[#%] $')
        self.console.sendline('exec /bin/sh')
        self.console.sendline("stty -echo; PS1='READ''Y> '")
        self.console.expect('READY> ')

    def run(self, command, timeout=300):
        """ :return: (exit code, output) """
        self.console.sendline('%s; echo "RC""=$?="' % command)
        self.console.expect(r'RC=(\d+)=', timeout=timeout)
        # the shell repeats the command while it is typed
        output, code = self.console.before.split('echo "RC""=$?="')[-1], int(self.console.match.group(1))
        self.console.expect('READY> ')
        return code, output.replace('\r', '').strip()

    def get(self, path):
        try:
            return self.web.get(WEB + path, timeout=180)
        except requests.RequestException as exc:
            answer = requests.Response()
            answer.status_code, answer._content = 0, str(exc).encode()
            return answer

    def post(self, path, data=None, form=False, timeout=900):
        """ an answer that is not good is a failure of its own """
        token = re.search(r'X-CSRFToken", "([^"]+)"', self.web.get(WEB + '/ui/bergfried/', timeout=60).text)
        try:
            answer = self.web.post(WEB + path, timeout=timeout, headers={'X-CSRFToken': token.group(1) if token else ''}, **{'data' if form else 'json': data or {}})
            value = answer.json()
        except (requests.RequestException, ValueError) as exc:
            value = {'error': str(exc)}
        good = value.get('result') == 'saved' or str(value.get('status')).strip().lower() in ('ok', 'done')
        result('setting ' + path, good, '' if good else value)
        return value

    def post_search(self, path, data):
        token = re.search(r'X-CSRFToken", "([^"]+)"', self.web.get(WEB + '/ui/bergfried/', timeout=60).text)
        try:
            return self.web.post(WEB + path, json=data, timeout=120, headers={'X-CSRFToken': token.group(1) if token else ''}).json().get('rows') or []
        except (requests.RequestException, ValueError):
            return []

    def open_web(self):
        for _ in range(60):
            try:
                page = self.web.get(WEB + '/', timeout=10).text
                break
            except requests.RequestException:
                time.sleep(3)
        token = re.search(r'<input type="hidden" name="([^"]+)" value="([^"]+)"', page)
        answer = self.web.post(WEB + '/', data={token.group(1): token.group(2), 'usernamefld': 'root', 'passwordfld': 'opnsense', 'login': '1'}, timeout=60)
        return 'usernamefld' not in answer.text


def until(question, seconds=90):
    """ :return: (good, last answer) of question(), which is asked until it is good """
    end = time.time() + seconds
    while True:
        good, answer = question()
        if good or time.time() > end:
            return good, answer
        time.sleep(3)


def protection(fw, ca, certificate, key):
    """ from the first policy to the login in front of a web page, as chapter 6 of the manual describes it """
    def ask(name, server='192.168.1.1', kind='A'):
        return client('dig +short +time=3 +tries=1 @%s %s %s' % (server, name, kind))[1]

    def curl(options, seconds=30):
        return client('curl -sS -m %d %s' % (seconds, options), seconds + 30)

    host = {'enabled': '1', 'domain': 'example.test', 'rr': 'A', 'server': '11.11.11.1'}
    fw.post('/api/unbound/settings/addHostOverride', {'host': dict(host, hostname='shop')})
    fw.post('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': 'Test CA', 'crt_payload': ca}})
    fw.run('configctl system trust configure; configctl unbound restart')
    result('client: internet without policies', *until(lambda: (curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1] == '200', curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1])))
    result('client: web server', *until(lambda: ('hello' in curl('http://shop.example.test/x')[1], curl('http://shop.example.test/x')[1])))
    speed('without policies')

    print('== names', flush=True)
    fw.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1', 'sni_layer': '1'}, 'enforce': {'enabled': '1', 'interfaces': 'lan'},
                                                          'threat': {'enabled': '1', 'inbound_interfaces': 'wan', 'outbound_interfaces': 'lan', 'lists': 'c2,drop,compromised,malware-medium'}}})
    fw.post('/api/bergfried/policy/add_object', {'object': {'name': 'Forbidden', 'domains': 'iana.org'}})
    entries = 'app:tiktok=block'
    policy = {'enabled': '1', 'name': 'Devices', 'interfaces': 'lan', 'network': 'any', 'entries': entries, 'log': '1', 'safesearch': 'strict',
              'urls': 'block shop.example.test/secret', 'ips': 'clients', 'ips_mode': 'protect'}
    fw.post('/api/bergfried/security/add_policy', {'security': policy})
    fw.post('/api/bergfried/service/reconfigure')
    result('application blocked by name', *until(lambda: (ask('www.tiktok.com') in ('0.0.0.0', ''), ask('www.tiktok.com'))))
    result('another DNS server is redirected', ask('www.tiktok.com', '8.8.8.8') in ('0.0.0.0', ''), ask('www.tiktok.com', '8.8.8.8'))
    result('SafeSearch', 'forcesafesearch' in ask('www.google.de') or '216.239.38.120' in ask('www.google.de'), ask('www.google.de'))
    result('canary of Firefox', 'NXDOMAIN' in client('dig @192.168.1.1 use-application-dns.net')[1])
    result('other names go on', bool(re.match(r'[0-9.]+', ask('www.example.org'))), ask('www.example.org'))

    print('== intrusion prevention', flush=True)
    fw.post('/api/ids/settings/set', {'ids': {'general': {'enabled': '1', 'mode': 'netmap', 'interfaces': 'lan'}}})
    fw.post('/api/ids/service/reconfigure')
    fw.post('/api/bergfried/service/reconfigure')
    address = sh('dig +short @8.8.8.8 www.tiktok.com | grep -m1 "^[0-9]"')[1]
    normal = lambda: (curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1] == '200', curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1])  # noqa: E731
    result('internet through Suricata', *until(normal, 300))
    result('blocked by the server name, past the DNS', *until(lambda: (lambda x: (x[0] != 0, x[1][-160:]))(curl('-o /dev/null --resolve www.tiktok.com:443:%s https://www.tiktok.com/' % address, 10)), 300))
    result('known pattern of a trojan', *until(lambda: (lambda x: ('hello' not in x[1], x[1][-160:]))(curl('-A BlackSun http://shop.example.test/x', 8)), 120))
    speed('IPS and server names')

    print('== decryption', flush=True)
    fw.post('/api/bergfried/tls/set', {'tls': {'enabled': '1', 'legal_ack': '1', 'interfaces': 'lan'}})
    fw.post('/api/bergfried/tls/setup', {'legal': '1', 'proxy': '1', 'malware': '0'}, form=True)
    open('/tmp/firewall.crt', 'w').write(fw.get('/api/bergfried/tls/ca').text)
    tls = '--cacert /tmp/firewall.crt '
    issuer = lambda name: curl(tls + '-kv https://%s/ 2>&1 | grep "issuer:"' % name)[1]  # noqa: E731
    result('page decrypted', *until(lambda: (lambda x: ('hello' in x, x[-300:]))(curl(tls + 'https://shop.example.test/x')[1]), 120))
    result('bank is not decrypted', 'issuer' in issuer('www.sparkasse.de') and issuer('www.sparkasse.de') != issuer('shop.example.test'), issuer('www.sparkasse.de'))
    fw.post('/api/bergfried/htmlfilter/set', {'htmlfilter': {'enabled': '1', 'ads': '1', 'cookies': '1', 'ips': '1'}})
    fw.post('/api/bergfried/htmlfilter/reconfigure')
    page = lambda: curl(tls + 'https://shop.example.test/page')[1]  # noqa: E731
    result('HTML filter: page without advertisement', *until(lambda: ('Welcome' in page() and ('display' in page() or 'Buy now' not in page()), page()[-900:]), 180))
    result('URL rule', *until(lambda: (lambda x: ('hello' not in x and 'ergfried' in x, x[-200:]))(curl(tls + 'https://shop.example.test/secret')[1])))
    result('the rest of the site', 'hello' in curl(tls + 'https://shop.example.test/public')[1])
    result('trojan in decrypted traffic', *until(lambda: (lambda x: ('hello' not in x, x[-200:]))(curl(tls + '-A BlackSun https://shop.example.test/x', 15)[1]), 120))

    print('== data loss prevention', flush=True)
    fw.post('/api/bergfried/dlp/set', {'dlp': {'enabled': '1'}})
    fw.post('/api/bergfried/dlp/add_rule', {'rule': {'enabled': '1', 'name': 'Accounts', 'action': 'block', 'kinds': 'iban', 'count': '3'}})
    fw.post('/api/bergfried/htmlfilter/reconfigure')
    with open('/tmp/customers.csv', 'w') as handle:
        handle.write('Anna;DE89370400440532013000\nBernd;AT611904300234573201\nClara;NL91ABNA0417164300\n')

    def upload(text):
        Site.got.clear()
        answer = curl(tls + "-F '%s' https://shop.example.test/upload" % text)[1]
        return not any(b'DE8937' in x for x in Site.got), Site.got and 'arrived' or answer[-200:]
    result('three accounts do not leave', *until(lambda: upload('file=@/tmp/customers.csv')))
    result('another upload arrives', 'received' in curl(tls + '-F file=@/etc/hostname https://shop.example.test/upload')[1])
    speed('IPS, decryption and content', tls=True)

    print('== web application firewall', flush=True)
    fw.post('/api/trust/cert/add', {'cert': {'action': 'import', 'descr': 'intern', 'crt_payload': certificate, 'prv_payload': key}})
    refid = [x['refid'] for x in fw.get('/api/trust/cert/search').json()['rows'] if x['descr'] == 'intern']
    fw.post('/api/bergfried/waf/set', {'waf': {'enabled': '1', 'interfaces': 'wan'}})
    fw.post('/api/bergfried/waf/add_site', {'site': {'enabled': '1', 'name': 'intern', 'hosts': 'intern.example.test', 'backend': 'http://192.168.1.50:8000',
                                                     'certificates': refid[0] if refid else '', 'mode': 'block'}})
    fw.post('/api/bergfried/waf/reconfigure')
    outside = lambda path: sh("curl -sSk -m 15 --resolve intern.example.test:443:11.11.11.10 'https://intern.example.test/%s'" % path)[1]  # noqa: E731
    result('internal site from outside', *until(lambda: ('internal application' in outside(''), outside('')[-300:]), 120))
    result('attack on the internal site', 'internal application' not in outside('?q=%3Cscript%3Ealert(1)%3C/script%3E'), outside('?q=%3Cscript%3Ealert(1)%3C/script%3E')[-200:])

    print('== afterwards', flush=True)
    time.sleep(130)
    rows = fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 500, 'hours': 24})
    layers = {}
    for row in rows:
        layers[row.get('layer')] = layers.get(row.get('layer'), 0) + 1
    result('events', len(layers) > 2, layers)
    text = fw.run('configctl bergfried selftest')[1]
    for item in json.loads(text[text.index('['):]):
        print('        self test, %s: %s, %s' % (item['name'], item['status'], item['detail']), flush=True)
        if item['status'] == 'fail':
            failed.append('self test, ' + item['name'])
    print(json.dumps(fw.get('/api/bergfried/service/overview').json())[:3000], flush=True)
    print(fw.run('top -b -o res 12 | cut -c1-100')[1], flush=True)


def speed(label, tls=False):
    """ through the firewall, both computers are this one: only good for comparing """
    options = '--cacert /tmp/firewall.crt' if tls else '--insecure'
    text = []
    for url in ('http://shop.example.test/300000000', 'https://shop.example.test/300000000'):
        code, out = client("curl -s %s -m 60 -o /dev/null -w '%%{speed_download} %%{size_download}' %s" % (options, url), 90)
        text.append('%s %s Mbit/s%s' % (url.split(':')[0], round(float(out.split()[0]) * 8 / 1e6) if out[:1].isdigit() else '-', '' if out.endswith(' 300000000') else ' (incomplete: %s, %s)' % (code, out)))
        code, out = client("sh -c 'for i in $(seq 40); do curl -s %s -m 20 -o /dev/null -w \"%%{time_total}\\n\" %s; done'" % (options, url.replace('300000000', '1000')), 900)
        times = sorted(float(x) for x in re.findall(r'^\d+\.\d+$', out, re.M)) or [0]
        text.append('new connection with a small answer %.1f ms (p50), %.1f ms (slowest of 40)' % (times[len(times) // 2] * 1000, times[-1] * 1000))
    print('        speed, %s: %s' % (label, '; '.join(text)), flush=True)


def main(image):
    started = time.time()
    network()
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    material = servers(folder)
    fw = Firewall(image)
    try:
        fw.login()
        print('%s, started in %d s' % (fw.run('opnsense-version; freebsd-version')[1].replace('\n', ', '), time.time() - started), flush=True)
        for _ in range(30):
            if fw.run('host -W 2 pkg.opnsense.org')[0] == 0:
                break
            time.sleep(4)
        result('internet', fw.run('fetch -qo /dev/null https://pkg.opnsense.org/')[0] == 0, fw.run('ifconfig vtnet1 | grep inet; df -h /')[1])
        fw.run('fetch -qo /usr/local/etc/ssl/bergfried.pub https://raw.githubusercontent.com/zwiebelchen/bergfried/main/keys/bergfried.pub')
        fw.run('printf \'bergfried: {\\n url: "https://zwiebelchen.github.io/bergfried/repo",\\n signature_type: "pubkey",\\n pubkey: '
               '"/usr/local/etc/ssl/bergfried.pub",\\n enabled: yes\\n}\\n\' > /usr/local/etc/pkg/repos/bergfried.conf')
        code, text = fw.run('pkg update -f 2>&1 | tail -5; pkg upgrade -y > /tmp/upgrade.log 2>&1; tail -3 /tmp/upgrade.log', 1800)
        print(text, flush=True)
        code, text = fw.run('pkg install -y os-bergfried-suite > /tmp/install.log 2>&1; R=$?; tail -15 /tmp/install.log; (exit $R)', 1800)
        result('installation of os-bergfried-suite', code == 0, text[-800:])
        print(fw.run('pkg info | grep -e bergfried -e geoblock -e "^opnsense-26"')[1], flush=True)
        result('web login', fw.open_web())
        fw.run('rm -f /tmp/PHP_errors.log /var/lib/php/tmp/PHP_errors.log')
        for page in PAGES:
            answer = fw.get('/ui/bergfried/' + page)
            result('page /ui/bergfried/' + page, answer.status_code == 200 and 'id="navigation"' in answer.text and 'usernamefld' not in answer.text, answer.status_code)
        result('page /ui/geoblock', fw.get('/ui/geoblock').status_code == 200)
        for name in STATUS:
            answer = fw.get('/api/bergfried/' + name)
            try:
                data = answer.json()
            except ValueError:
                data = None
            result('api ' + name, answer.status_code == 200 and data is not None and 'errorMessage' not in data, '%d %s' % (answer.status_code, answer.text[:160]))
        code, text = fw.run('configctl bergfried selftest')
        try:
            for item in json.loads(text[text.index('['):]):
                print('        self test, %s: %s, %s' % (item['name'], item['status'], item['detail']), flush=True)
        except ValueError:
            result('self test', False, text)
        protection(fw, *material)
        errors = fw.run('cat /tmp/PHP_errors.log /var/lib/php/tmp/PHP_errors.log 2>/dev/null | grep -v "^$" | sort | uniq -c | tail -20')[1]
        result('no errors of PHP', not errors, errors)
        errors = fw.run('grep -h -i -e traceback -e "bergfried.*error" -e "error.*bergfried" /var/log/configd/latest.log /var/log/system/latest.log | cut -c1-300 | tail -20')[1]
        result('no errors in the log', not errors, errors)
    finally:
        fw.console.terminate(True)
    print('%d s, %s' % (time.time() - started, 'FAILED: ' + ', '.join(failed) if failed else 'everything works'))
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
