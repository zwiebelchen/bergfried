"""
Bergfried on a real OPNsense: starts the official image in QEMU, installs the plugins from the published repository
like an administrator does, opens every page and runs the self test.

    test-opnsense.py <OPNsense nano image, unpacked> [pair | soak <minutes>]     root; needs qemu, pexpect, requests, dnsmasq, dig, curl and aioquic in /opt/quic

    client 192.168.1.50 ---- LAN 192.168.1.1 [OPNsense] WAN, DHCP ---- 11.11.11.1 this computer ---- internet

The client is a network namespace of its own. This computer is also the web server on the internet, with a certificate of
its own CA. Afterwards the protection is switched on part by part, and the client tries whether it really works. "pair" starts two firewalls: central management, then high availability with
a virtual address (CARP) and the failure of the first one.
"""
import base64
import http.server
import os
import urllib.parse
import urllib.request
import json
import hashlib
import pty
import random
import re
import select
import socket
import subprocess
import ssl
import sys
import tempfile
import threading
import time
import tty

import pexpect
import requests

import benchmark

requests.packages.urllib3.disable_warnings()
PAGES = ['', 'assistant', 'overview', 'report', 'events', 'incidents', 'quota', 'vulnerabilities', 'compliance', 'history', 'central', 'tls', 'htmlfilter', 'dlp', 'cloud', 'sandbox', 'waf', 'yara', 'misp', 'identity', 'm365', 'gworkspace', 'endpoints', 'dpi', 'encdns']
STATUS = ['tls/refused', 'service/status', 'service/overview', 'service/selftest', 'service/report', 'central/status', 'history/list', 'incidents/list', 'quota/status', 'quota/searchItem', 'quota/get', 'm365/status', 'gworkspace/status', 'endpoints/status', 'compliance/report/30', 'events/firewalls', 'central/searchFirewall', 'htmlfilter/status', 'dlp/status',
          'dlp/searchRule', 'cloud/status', 'sandbox/status', 'cloud/searchRule', 'cloud/get', 'dlp/get', 'waf/status', 'waf/searchSite', 'waf/get', 'tls/status', 'identity/get', 'yara/status', 'misp/status', 'remote/status']
# netmap needs whole packets with checksums
PLAIN = ','.join(x + '=off' for x in ('csum', 'gso', 'guest_csum', 'guest_tso4', 'guest_tso6', 'guest_ecn', 'guest_ufo', 'host_tso4', 'host_tso6', 'host_ecn', 'host_ufo'))
HERE = os.path.dirname(os.path.abspath(__file__))
failed = []
rows = []
# what is on the firewall: commit of the packages and their versions, set at the installation
installed = ['', 'nothing']


def section(name):
    rows.append((name, None, ''))
    print('== ' + name, flush=True)


def published():
    """ :return: commit that the published packages were built from """
    try:
        with urllib.request.urlopen('https://zwiebelchen.github.io/bergfried/commit.txt', timeout=20) as answer:
            built = answer.read().decode().strip()
    except (OSError, ValueError):
        built = ''
    return built if re.match(r'^[0-9a-f]{40}$', built) else ''


def origin():
    """ what was tested, with which script and where """
    built = installed[0]
    own = subprocess.run(['git', '-c', 'safe.directory=*', '-C', HERE, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    link = 'https://github.com/zwiebelchen/bergfried'
    lines = ['* Packages built from commit: %s' % ('[`%s`](%s/commit/%s)' % (built[:12], link, built) if built else 'unknown'),
             '* Test script of commit: [`%s`](%s/commit/%s)' % (own[:12], link, own)]
    if os.environ.get('GITHUB_RUN_ID'):
        lines.append('* Run: [%s](%s/actions/runs/%s)' % (os.environ['GITHUB_RUN_ID'], link, os.environ['GITHUB_RUN_ID']))
    return lines + ['* Tested: %s UTC' % time.strftime('%Y-%m-%d %H:%M', time.gmtime()), '* Installed: %s' % installed[1]]


def report():
    """ the results as a page of GitHub: made from this run, not written by hand """
    target = os.environ.get('GITHUB_STEP_SUMMARY')
    lines = []
    for name, good, detail in rows:
        text = re.sub(r'\s+', ' ', str(detail)).replace('|', '/').replace('<', '&lt;')[:600 if isinstance(good, str) else 160]
        if good is None:
            lines += ['', '### ' + name, '', '| Check | Result | |', '|---|---|---|'] if name else []
        else:
            lines.append('| %s | %s | %s |' % (name, good if isinstance(good, str) else '✅' if good else '❌ **failed**', text))
    count = [x[1] for x in rows if isinstance(x[1], bool)]
    lines = ['# Bergfried on a real OPNsense', ''] + origin() + ['', '%d of %d checks passed.' % (sum(count), len(count))] + lines
    for filename in filter(None, (target, '/tmp/report.md')):
        with open(filename, 'a' if filename == target else 'w') as handle:
            handle.write('\n'.join(lines) + '\n')


def result(name, good, detail=''):
    rows.append((name, bool(good), detail))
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
# the firewall announces its network: this computer must not take an address there, its answers would not pass the firewall any more
sysctl -qw net.ipv6.conf.default.accept_ra=0 net.ipv6.conf.default.autoconf=0
sysctl -qw net.ipv4.ip_forward=1; sysctl -qw net.bridge.bridge-nf-call-iptables=0 || true
for x in lan wan; do ip link add br-$x type bridge; ip link set br-$x up
for y in 1 2; do ip tuntap add dev tap-$x$y mode tap; ip link set tap-$x$y master br-$x up; done; done
ip addr add 192.168.1.2/24 dev br-lan; ip addr add 11.11.11.1/24 dev br-wan
ip netns add client; ip netns exec client sysctl -qw net.ipv6.conf.default.accept_ra=0 net.ipv6.conf.default.autoconf=0; ip link add veth-c type veth peer name eth0 netns client; ip link set veth-c master br-lan up
ip netns exec client ip link set lo up; ip netns exec client ip addr add 192.168.1.50/24 dev eth0
ip netns exec client ip link set eth0 up; ip netns exec client ip route add default via 192.168.1.1
mkdir -p /etc/netns/client; echo 'nameserver 192.168.1.1' > /etc/netns/client/resolv.conf
ip -6 addr add fd11::1/64 dev br-wan nodad; ip -6 route add fd00:1::/64 via fd11::10
ip netns exec client ip -6 addr add fd00:1::50/64 dev eth0 nodad; ip netns exec client ip -6 route add default via fd00:1::1
iptables -I FORWARD -j ACCEPT; iptables -t nat -I POSTROUTING -s 11.11.11.0/24 ! -d 11.11.11.0/24 -j MASQUERADE
dnsmasq --interface=br-wan --bind-interfaces --port=0 --dhcp-range=11.11.11.10,11.11.11.12,12h --dhcp-host=52:54:00:01:00:02,11.11.11.10 --dhcp-host=52:54:00:02:00:02,11.11.11.12 --dhcp-option=6,8.8.8.8""")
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
        if self.path.startswith('/who'):
            body = self.client_address[0].encode()
        if self.path.startswith('/fake'):
            body = b'<!DOCTYPE html><html><head><title>Netflix - Login</title></head><body><img alt="Netflix"><form><input type="password"></form></body></html>'
        if self.path.startswith('/yara'):
            body = b'MZ harmless, but the word bergfried-yara-test is in it' + b'.' * 3000
        if self.path.startswith('/eicar'):
            # the harmless test file every scanner knows, in two parts so that this file here is not taken for it
            body = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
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


class Provider(http.server.BaseHTTPRequestHandler):
    """ a small provider for the sign-in (OpenID Connect), where everybody is already signed in as "user" """
    key, user, seen = '', 'max@example.com', {}
    issuer = 'https://shop.example.test:9443'

    def log_message(self, *args):
        pass

    def answer(self, value):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

    def do_GET(self):
        where = urllib.parse.urlsplit(self.path)
        if where.path.endswith('/openid-configuration'):
            self.answer({'issuer': self.issuer, 'authorization_endpoint': self.issuer + '/authorize', 'token_endpoint': self.issuer + '/token', 'jwks_uri': self.issuer + '/keys'})
        elif where.path == '/authorize':
            query = dict(urllib.parse.parse_qsl(where.query))
            self.seen.update(query)
            self.send_response(302)
            self.send_header('Location', query['redirect_uri'] + '?' + urllib.parse.urlencode({'code': 'c0de', 'state': query['state']}))
            self.send_header('Content-Length', '0')
            self.end_headers()
        else:
            modulus = subprocess.run(['openssl', 'rsa', '-in', self.key, '-noout', '-modulus'], capture_output=True, text=True).stdout.strip().split('=')[1]
            self.answer({'keys': [{'kty': 'RSA', 'use': 'sig', 'kid': 'k1', 'n': self.b64(bytes.fromhex(modulus)), 'e': 'AQAB'}]})

    def do_POST(self):
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode()))
        if form.get('client_secret') != 'test-secret' or self.b64(hashlib.sha256(form.get('code_verifier', '').encode()).digest()) != self.seen.get('code_challenge'):
            return self.answer({'error': 'invalid_grant'})
        text = '.'.join(self.b64(json.dumps(x).encode()) for x in ({'alg': 'RS256', 'kid': 'k1'}, {
            'iss': self.issuer, 'aud': 'test-client', 'exp': time.time() + 600, 'nonce': self.seen.get('nonce'), 'sub': '1', 'preferred_username': Provider.user}))
        signature = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', self.key], input=text.encode(), capture_output=True).stdout
        return self.answer({'id_token': text + '.' + self.b64(signature)})


class Server6(benchmark.Server):
    address_family = socket.AF_INET6


def servers(folder):
    """ :return: (own CA, certificate, key) in PEM """
    code, text = sh("""cd %s && set -e
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj '/CN=Test CA of the internet' -addext keyUsage=critical,keyCertSign
openssl req -newkey rsa:2048 -nodes -keyout web.key -out web.csr -subj /CN=shop.example.test
printf 'subjectAltName=DNS:shop.example.test,DNS:shop6.example.test,DNS:www.fromsmash.com,DNS:www.tiktok.com,DNS:intern.example.test\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out web.crt""" % folder)
    if code:
        sys.exit('certificates: ' + text)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder + '/web.crt', folder + '/web.key')
    for address, port in ((x, y) for x in ('11.11.11.1', 'fd11::1') for y in (80, 443, 8080, 8443)):
        server = (Server6 if ':' in address else benchmark.Server)((address, port), Site)
        if port in (443, 8443):
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    subprocess.Popen(['/opt/quic/bin/python', os.path.join(HERE, 'quic.py'), 'server', folder + '/web.crt', folder + '/web.key', '11.11.11.1', 'fd11::1'])
    Provider.key = folder + '/web.key'
    provider = http.server.ThreadingHTTPServer(('11.11.11.1', 9443), Provider)
    provider.socket = context.wrap_socket(provider.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    os.makedirs(folder + '/intern')
    with open(folder + '/intern/index.html', 'w') as handle:
        handle.write('internal application')
    with open(folder + '/intern/broken.html', 'w') as handle:
        handle.write("<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '1' at line 1</body></html>")
    subprocess.Popen(['ip', 'netns', 'exec', 'client', 'python3', '-m', 'http.server', '8000', '-d', folder + '/intern'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return [open('%s/%s' % (folder, x)).read() for x in ('ca.crt', 'web.crt', 'web.key')]


def pump(command):
    """
    Between QEMU and pexpect: always reads. When nobody takes what the serial port says, for example during a long
    download, QEMU stops the port, and the kernel that writes a message there stands still with all its interfaces.
    """
    pid, port = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)
    tty.setraw(0)
    os.set_blocking(1, False)
    waiting = b''
    while True:
        ready, free, _ = select.select([0, port], [1] if waiting else [], [])
        try:
            if port in ready:
                waiting += os.read(port, 65536)
            if 0 in ready:
                os.write(port, os.read(0, 4096))
            if free:
                waiting = waiting[os.write(1, waiting):]
        except BlockingIOError:
            continue
        except OSError:
            break
    os.set_blocking(1, True)
    os.write(1, waiting)


class Firewall:
    def __init__(self, image, number=1):
        self.number, self.address = number, '192.168.1.%d' % (1 if number == 1 else 3)
        disk = '/tmp/opnsense%d.qcow2' % number
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', image, '-F', 'raw', disk, '20G'], check=True)
        self.start()
        self.site = 'https://' + self.address
        self.web = requests.Session()
        self.web.verify = False
        # the redirect after the login has a body that is longer than announced
        self.web.headers['Connection'] = 'close'

    def start(self):
        number, disk = self.number, '/tmp/opnsense%d.qcow2' % self.number
        self.console = pexpect.spawn(sys.executable, [
            os.path.abspath(__file__), 'pump', 'qemu-system-x86_64',
            '-enable-kvm', '-cpu', 'host', '-smp', '4', '-m', '6144', '-nographic', '-drive', 'file=%s,if=virtio' % disk,
            '-netdev', 'tap,id=lan,ifname=tap-lan%d,script=no,downscript=no' % number, '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:0%d:00:01,' % number + PLAIN,
            '-netdev', 'tap,id=wan,ifname=tap-wan%d,script=no,downscript=no' % number, '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:0%d:00:02,' % number + PLAIN],
            timeout=600, encoding='utf-8', codec_errors='replace')
        self.console.logfile_read = open('/tmp/console%d.log' % number, 'a')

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
        # neither the line editor nor the terminal may repeat or wrap the commands
        self.console.sendline("set +E +V; stty -echo cols 1000; PS1='READ''Y> '")
        self.console.expect('READY> ')

    def run(self, command, timeout=300):
        """ :return: (exit code, output) """
        self.console.sendline('%s; echo "RC""=$?="' % command)
        self.console.expect(r'RC=(\d+)=', timeout=timeout)
        output, code = self.console.before, int(self.console.match.group(1))
        self.console.expect('READY> ')
        return code, output.replace('\r', '').strip()

    def get(self, path):
        try:
            return self.web.get(self.site + path, timeout=180)
        except requests.RequestException as exc:
            answer = requests.Response()
            answer.status_code, answer._content = 0, str(exc).encode()
            return answer

    def post(self, path, data=None, form=False, timeout=900, check=True):
        """ an answer that is not good is a failure of its own """
        token = re.search(r'X-CSRFToken", "([^"]+)"', self.web.get(self.site + '/ui/bergfried/', timeout=60).text)
        try:
            answer = self.web.post(self.site + path, timeout=timeout, headers={'X-CSRFToken': token.group(1) if token else ''}, **{'data' if form else 'json': data or {}})
            value = answer.json()
        except (requests.RequestException, ValueError) as exc:
            value = {'error': str(exc)}
        good = value.get('result') in ('saved', 'ok', 'deleted') or str(value.get('status')).strip().lower() in ('ok', 'done')
        if check:
            result('setting ' + path, good, '' if good else value)
        return value

    def post_search(self, path, data):
        token = re.search(r'X-CSRFToken", "([^"]+)"', self.web.get(self.site + '/ui/bergfried/', timeout=60).text)
        try:
            return self.web.post(self.site + path, json=data, timeout=120, headers={'X-CSRFToken': token.group(1) if token else ''}).json().get('rows') or []
        except (requests.RequestException, ValueError):
            return []

    def open_web(self):
        for _ in range(60):
            try:
                page = self.web.get(self.site + '/', timeout=10).text
                break
            except requests.RequestException:
                time.sleep(3)
        token = re.search(r'<input type="hidden" name="([^"]+)" value="([^"]+)"', page)
        answer = self.web.post(self.site + '/', data={token.group(1): token.group(2), 'usernamefld': 'root', 'passwordfld': 'opnsense', 'login': '1'}, timeout=60)
        return 'usernamefld' not in answer.text


def until(question, seconds=90):
    """ :return: (good, last answer) of question(), which is asked until it is good """
    end = time.time() + seconds
    while True:
        good, answer = question()
        if good or time.time() > end:
            return good, answer
        time.sleep(3)


def matrix(label, names, trojan=False, decrypted=False):
    """
    The same questions for IPv4 and IPv6, TLS 1.2 and 1.3, TCP and QUIC: what is allowed passes, what is not does not

    :param names: is www.tiktok.com blocked?
    :param decrypted: TLS inspection is on, QUIC has to be blocked then: nobody could look into it
    """
    for version, address in (('IPv4', '11.11.11.1'), ('IPv6', 'fd11::1')):
        target = '[%s]' % address if ':' in address else address

        def fetch(name, options='', path='x', scheme='https'):
            # a new connection every time, the certificate is not the question here
            code, out = client("curl -sSk -m 8 %s --resolve '%s:%d:%s' %s://%s/%s" % (options, name, 443 if scheme == 'https' else 80, target, scheme, name, path), 30)
            return 'hello' in out, out[-160:]

        def quic(name):
            out = client('/opt/quic/bin/python %s client %s %s' % (os.path.join(HERE, 'quic.py'), address, name), 30)[1]
            return 'no connection' not in out and 'connected' in out, out[-160:]

        def expect(what, question, wanted):
            result('%s, %s: %s' % (label, version, what + (' passes' if wanted else ' is blocked')), *until(lambda: (lambda x: (x[0] == wanted, x[1]))(question()), 20))
        expect('HTTP', lambda: fetch('shop.example.test', scheme='http'), True)
        for tls, option in (('TLS 1.2', '--tls-max 1.2'), ('TLS 1.3', '--tlsv1.3')):
            expect(tls, lambda: fetch('shop.example.test', option), True)  # noqa: B023
            if names:
                expect(tls + ' to a blocked name', lambda: fetch('www.tiktok.com', option), False)  # noqa: B023
        expect('QUIC', lambda: quic('shop.example.test'), not decrypted)
        if names and not decrypted:
            expect('QUIC to a blocked name', lambda: quic('www.tiktok.com'), False)
        if trojan:
            expect('trojan', lambda: fetch('shop.example.test', '-A BlackSun', scheme='http'), False)
        if trojan and decrypted:
            expect('trojan in decrypted traffic', lambda: fetch('shop.example.test', '-A BlackSun'), False)


def evade(kind, *arguments):
    """ :return: {technique: (passed, detail)}, see evade.py """
    out = client('/opt/quic/bin/python %s %s %s' % (os.path.join(HERE, 'evade.py'), kind, ' '.join(arguments)), 400)[1]
    return {x['technique']: (x['passed'], x['detail']) for x in (json.loads(y) for y in out.splitlines() if y.startswith('{'))}


# the name is not readable for anybody between the client and the server
HIDDEN = ('other name in the handshake', 'no name in the handshake', 'ECH, only a harmless name readable')
ADDRESSES = {'IPv4': '11.11.11.1', 'IPv6': 'fd11::1'}
# what works without any protection: a way that never works proves nothing
possible = {}


def evasions(fw, label, blocked=None, open_names=(), open_dns=()):
    """
    Is a blocked application still blocked when somebody works around it, and does everything harmless still pass?

    :param blocked: None: measure what is possible without protection
    :param open_names: known limits: ways that are only reported
    """
    def both(name, other):
        found = {}
        threads = [threading.Thread(target=lambda v=v, a=a: found.update({v: evade('names', a, name, other)})) for v, a in ADDRESSES.items()]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return found
    section('ways around a block, ' + label)
    answers = dict(both('www.tiktok.com', 'shop.example.test'), DNS=evade('dns', 'www.tiktok.com'))
    if blocked is None:
        possible.update({(v, x): z[1] for v, y in answers.items() for x, z in y.items() if z[0]})
        result('ways that work without protection', len([x for x in possible if x[0] != 'DNS']) >= 40, '; '.join('%s: %s: %s' % (v, x, z[1]) for v, y in answers.items() for x, z in y.items() if not z[0]) or 'all')
        return
    total = closed = 0
    for version, found in answers.items():
        for technique, (passed, detail) in found.items():
            if (version, technique) not in possible:
                continue
            total, closed = total + 1, closed + (not passed)
            if technique in (open_dns if version == 'DNS' else open_names):
                rows.append(('%s, %s: %s' % (label, version, technique), 'blocked' if not passed else 'passes, known limit', detail))
                print('info    %s, %s: %s: %s' % (label, version, technique, 'passes, known limit: ' + detail if passed else 'blocked'), flush=True)
            else:
                result('%s, %s: %s' % (label, version, technique), not passed, detail)
    if label != 'no protection':
        # a second Suricata, or one that was started in the middle of this
        running = fw.run("pgrep -lf 'suricata[.]pid'; echo; ls -lT /usr/local/etc/suricata/conf.d; ps -axo lstart,command | grep '[s]uricata.pid'; grep -h -i -e notice -e error $(ls -t /var/log/suricata/*.log | head -1) | tail -12; echo; grep -h -i 'suricata' /var/log/system/latest.log /var/log/configd/latest.log | grep -v generated | cut -c1-220 | tail -25; date")[1]
        result('one Suricata, started before', running.split('\n\n')[0].count('suricata.yaml') in (1, 2), running[-1500:])
        print(running[-6000:], flush=True)
    rows.append(('blocked, of the ways that work without protection', '%d of %d' % (closed, total), ''))
    print('        %s: %d of %d ways blocked' % (label, closed, total), flush=True)
    # a client that speaks like this without wanting to get around anything
    harmless = {(v, x): z for v, y in both('shop.example.test', 'shop.example.test').items() for x, z in y.items() if (v, x) in possible}
    wrong = ['%s: %s: %s' % (v, x, z[1]) for (v, x), z in harmless.items() if not z[0]]
    if label == 'IPS':
        result('the same ways to an allowed name', harmless and not wrong, '; '.join(wrong) or '%d pass' % len(harmless))
    else:
        rows.append(('the same ways to an allowed name', '%d of %d pass' % (len(harmless) - len(wrong), len(harmless)), '; '.join(wrong)))
        print('info    the same ways to an allowed name, not passed: %s' % ('; '.join(wrong) or 'none'), flush=True)


def ipv6(fw):
    """ fixed addresses, the rules of OPNsense allow IPv6 from the LAN """
    fw.run("php -r 'require_once(\"config.inc\"); require_once(\"util.inc\"); $config[\"interfaces\"][\"lan\"][\"ipaddrv6\"] = \"fd00:1::1\"; $config[\"interfaces\"][\"lan\"][\"subnetv6\"] = \"64\"; "
           "$config[\"interfaces\"][\"wan\"][\"ipaddrv6\"] = \"fd11::10\"; $config[\"interfaces\"][\"wan\"][\"subnetv6\"] = \"64\"; "
           # this "internet" has private IPv6 addresses, OPNsense blocks those at the WAN
           "unset($config[\"interfaces\"][\"wan\"][\"blockpriv\"]); write_config(\"IPv6\");'")
    fw.run('configctl interface reconfigure lan; configctl interface reconfigure wan; configctl filter reload')


def protection(fw, ca, certificate, key):
    """ from the first policy to the login in front of a web page, as chapter 6 of the manual describes it """
    def ask(name, server='192.168.1.1', kind='A'):
        return client('dig +short +time=3 +tries=1 @%s %s %s' % (server, name, kind))[1]

    def curl(options, seconds=30):
        return client('curl -sS -m %d %s' % (seconds, options), seconds + 30)

    host = {'enabled': '1', 'domain': 'example.test', 'rr': 'A', 'server': '11.11.11.1'}
    fw.post('/api/unbound/settings/addHostOverride', {'host': dict(host, hostname='shop')})
    # DNS requests in the event log
    fw.post('/api/unbound/settings/set', {'unbound': {'general': {'stats': '1'}}})
    fw.post('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': 'Test CA', 'crt_payload': ca}})
    fw.run('configctl system trust configure; configctl unbound restart')
    result('client: internet without policies', *until(lambda: (curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1] == '200', curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1])))
    result('client: web server', *until(lambda: ('hello' in curl('http://shop.example.test/x')[1], curl('http://shop.example.test/x')[1])))
    ipv6(fw)
    result('client: internet after the change', *until(lambda: (curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1] == '200', ''), 120))
    result('client: IPv6', *until(lambda: (lambda x: ('hello' in x, x[-200:]))(curl("--resolve 'shop.example.test:80:[fd11::1]' http://shop.example.test/x")[1])))
    matrix('no protection', names=False)
    evasions(fw, 'no protection')
    section('client')
    speed('without policies')

    section('names')
    fw.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1', 'sni_layer': '1'}, 'enforce': {'enabled': '1', 'interfaces': 'lan'},
                                                          'threat': {'enabled': '1', 'inbound_interfaces': 'wan', 'outbound_interfaces': 'lan', 'lists': 'c2,drop,compromised,malware-medium,malware-links,phishing-links'}}})
    fw.post('/api/bergfried/policy/add_object', {'object': {'name': 'Forbidden', 'domains': 'iana.org'}})
    entries = 'app:tiktok=block'
    policy = {'enabled': '1', 'name': 'Devices', 'interfaces': 'lan', 'network': 'any', 'entries': entries, 'log': '1', 'safesearch': 'strict',
              'urls': 'block shop.example.test/secret', 'ips': 'clients', 'ips_mode': 'protect'}
    fw.post('/api/bergfried/security/add_policy', {'security': policy})
    fw.post('/api/bergfried/service/reconfigure')
    began = time.time()
    # no answer at all is Unbound that starts again
    result('application blocked by name', *until(lambda: (ask('www.tiktok.com').strip() == '0.0.0.0', ask('www.tiktok.com')), 150))
    print('        after %d s' % (time.time() - began), flush=True)
    result('another DNS server is redirected', ask('www.tiktok.com', '8.8.8.8') in ('0.0.0.0', ''), ask('www.tiktok.com', '8.8.8.8'))
    result('SafeSearch', 'forcesafesearch' in ask('www.google.de') or '216.239.38.120' in ask('www.google.de'), ask('www.google.de'))
    result('application blocked by name, over IPv6', ask('www.tiktok.com', 'fd00:1::1', 'AAAA') in ('::', '') and ask('www.tiktok.com', 'fd00:1::1') in ('0.0.0.0', ''), ask('www.tiktok.com', 'fd00:1::1', 'AAAA'))
    result('another DNS server is redirected, over IPv6', ask('www.tiktok.com', 'fd11::1') in ('0.0.0.0', ''), ask('www.tiktok.com', 'fd11::1'))
    result('names over IPv6', bool(re.match(r'[0-9.]+', ask('www.example.org', 'fd11::1'))), ask('www.example.org', 'fd11::1'))
    result('canary of Firefox', 'NXDOMAIN' in client('dig @192.168.1.1 use-application-dns.net')[1])
    result('other names go on', bool(re.match(r'[0-9.]+', ask('www.example.org'))), ask('www.example.org'))

    section('intrusion prevention')
    # the rules come from the page of OPNsense, as the manual says
    rulesets = ','.join('emerging-%s.rules' % x for x in ('user_agents', 'malware', 'attack_response', 'exploit_kit', 'phishing', 'current_events', 'coinminer'))
    result('rule sets switched on', fw.post('/api/ids/settings/toggleRuleset/%s/1' % rulesets, check=False).get('status') == '1')
    result('rule sets downloaded', 'ok' in str(fw.post('/api/ids/service/updateRules', check=False).get('status')).lower(), fw.run('ls -l /usr/local/etc/suricata/rules | tail -12')[1])
    fw.post('/api/ids/settings/set', {'ids': {'general': {'enabled': '1', 'mode': 'netmap', 'interfaces': 'lan'}}})
    fw.post('/api/ids/service/reconfigure')
    # the first Apply prepared it, so Suricata needs no second start
    result('Suricata starts with QUIC on every port', 'bergfried-quic.yaml' in fw.run('cat /usr/local/etc/suricata/suricata.yaml')[1], fw.run('ls -lT /usr/local/etc/suricata/conf.d')[1])
    fw.post('/api/bergfried/service/reconfigure')
    address = sh('dig +short @8.8.8.8 www.tiktok.com | grep -m1 "^[0-9]"')[1]
    normal = lambda: (curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1] == '200', curl('-o /dev/null -w "%{http_code}" https://www.example.org/')[1])  # noqa: E731
    result('internet through Suricata', *until(normal, 300))
    result('blocked by the server name, past the DNS', *until(lambda: (lambda x: (x[0] != 0, x[1][-160:]))(curl('-o /dev/null --resolve www.tiktok.com:443:%s https://www.tiktok.com/' % address, 10)), 300))
    result('known pattern of a trojan', *until(lambda: (lambda x: ('hello' not in x[1], x[1][-160:]))(curl('-A BlackSun http://shop.example.test/x', 8)), 120))
    matrix('IPS', names=True, trojan=True)
    evasions(fw, 'IPS', True, HIDDEN)
    section('intrusion prevention, speed')
    speed('IPS and server names')

    section('decryption')
    fw.post('/api/bergfried/tls/set', {'tls': {'enabled': '1', 'legal_ack': '1', 'interfaces': 'lan'}})
    fw.post('/api/bergfried/tls/setup', {'legal': '1', 'proxy': '1', 'malware': '0'}, form=True)
    open('/tmp/firewall.crt', 'w').write(fw.get('/api/bergfried/tls/ca').text)
    tls = '--cacert /tmp/firewall.crt '
    issuer = lambda name: curl(tls + '-kv https://%s/ 2>&1 | grep "issuer:"' % name)[1]  # noqa: E731
    result('page decrypted', *until(lambda: (lambda x: ('hello' in x, x[-300:]))(curl(tls + 'https://shop.example.test/x')[1]), 120))
    result('bank is not decrypted', 'issuer' in issuer('www.sparkasse.de') and issuer('www.sparkasse.de') != issuer('shop.example.test'), issuer('www.sparkasse.de'))
    # like an app: the certificate is refused during the handshake, curl only looks at it afterwards
    client("""python3 -c "import socket, ssl; ssl.create_default_context().wrap_socket(socket.create_connection(('shop.example.test', 443), 9), server_hostname='shop.example.test')" """)
    refused = fw.get('/api/bergfried/tls/refused').json()
    result('a program that refuses the certificate is listed', any(x['host'] == 'shop.example.test' and x['sure'] for x in refused.get('hosts') or []), refused)
    if 'exceptions' in fw.get('/api/bergfried/tls/get').json().get('tls', {}):
        # only for this device: straight to the server with its own certificate
        who = next((x['who'][0]['value'] for x in refused.get('hosts') or [] if x['host'] == 'shop.example.test' and x.get('who')), '')
        inspected = issuer('shop.example.test')
        fw.post('/api/bergfried/tls/except', {'pairs': 'shop.example.test=' + who}, form=True)
        fw.post('/api/bergfried/tls/reconfigure')
        good, answer = until(lambda: (issuer('shop.example.test') not in ('', inspected), (who, issuer('shop.example.test'), fw.run('pfctl -sn | grep "no rdr"; cat /var/db/bergfried/tls_exceptions*.json')[1][-900:])), 150)
        if not good:
            for command in ('cat /var/db/bergfried/tls_exceptions*.json; cat /usr/local/etc/bergfried/tls.json | cut -c1-900', 'cd /var/db/bergfried; for f in bergfried_tls_*.txt; do echo $f; cat $f; pfctl -t ${f%.txt} -T show; done',
                            'pfctl -vsn | grep -A2 bergfried_tls', 'grep -c "tls exceptions" /var/cron/tabs/root; ps aux | grep "[t]ls.py"; ls -l /var/run/bergfried_tls*',
                            'cd /usr/local/opnsense/scripts/bergfried; python3 -c "import tls; print(tls.load_settings()[\'exceptions\'], tls.resolve([\'shop.example.test\'])); print(tls.exceptions(0))"',
                            'grep -h bergfried_tls /var/log/configd/latest.log | tail -8'):
                print('-- %s\n%s' % (command, fw.run(command, 90)[1][-3000:]), flush=True)
        result('not decrypted for one device', good, answer)
        fw.post('/api/bergfried/tls/except', {'pairs': 'shop.example.test=' + who, 'remove': '1'}, form=True)
        fw.post('/api/bergfried/tls/reconfigure')
        result('decrypted again', *until(lambda: (issuer('shop.example.test') == inspected, issuer('shop.example.test')), 150))
    if 'browsers_only' in fw.get('/api/bergfried/tls/get').json().get('tls', {}):
        # telephones: Chrome is decrypted, apps pass. curl is no browser
        inspected, helper = issuer('shop.example.test'), os.path.join(os.path.dirname(os.path.abspath(__file__)), 'browser-hello.py')
        authority = re.search(r'CN ?= ?([^;,/]+)', inspected)
        look = lambda kind='': client('python3 %s shop.example.test "%s" %s' % (helper, authority.group(1).strip() if authority else '?', kind))[1].strip()[-90:]  # noqa: E731
        result('a browser and an app, both decrypted', *until(lambda: (lambda x: (x == ('found', 'found'), x))((look(), look('app'))), 30))
        fw.post('/api/bergfried/tls/set', {'tls': {'browsers_only': '192.168.1.0/24'}})
        fw.post('/api/bergfried/tls/reconfigure')
        good, answer = until(lambda: (lambda x: (x[0] == 'found' and x[1] == 'other certificate' and x[2] not in ('', inspected), x))((look(), look('app'), issuer('shop.example.test'))), 120)
        result('only browsers are decrypted', good, (answer, fw.run('ps -axww -o args | grep "[s]quid"; cat /etc/rc.conf.d/squid/bergfried; ls -l /usr/local/etc/squid/bergfried* /var/log/squid; tail -5 /var/log/squid/cache.log')[1][-1500:] if not good else ''))
        result('counted for the page', *until(lambda: (lambda x: (bool(x) and x[0]['browser'] > 0 and x[0]['other'] > 0, x))(fw.get('/api/bergfried/tls/status').json().get('browsers')), 90))
        fw.post('/api/bergfried/tls/set', {'tls': {'browsers_only': ''}})
        fw.post('/api/bergfried/tls/reconfigure')
        result('everything decrypted again', *until(lambda: (issuer('shop.example.test') == inspected, issuer('shop.example.test')), 120))
    fw.post('/api/bergfried/htmlfilter/set', {'htmlfilter': {'enabled': '1', 'ads': '1', 'cookies': '1', 'ips': '1'}})
    fw.post('/api/bergfried/htmlfilter/reconfigure')
    # only what a browser opens is changed
    browser = tls + "-H 'Accept: text/html' -A 'Mozilla/5.0' "

    def page():
        text = curl(browser + 'https://shop.example.test/page')[1]
        style = re.search(r'<link[^>]*href="?([^" >]*bergfried[^" >]*)', text)
        return text + (curl(browser + "'%s' | grep -o -m3 -e '[.#]ad_banner[^,{]*' -e '#onetrust-consent-sdk'" % style.group(1))[1] if style else '')
    result('HTML filter: page without advertisement', *until(lambda: (lambda x: ('Welcome' in x and 'bergfried' in x and ('Buy now' not in x or 'ad_banner' in x.split('</html>')[-1]), x[-900:]))(page()), 180))
    # for whom: chosen from the list on the page, somebody who is not there is not everybody
    fw.run('/usr/local/opnsense/scripts/bergfried/bergfried.py devices now')
    known = fw.get('/api/bergfried/devices/choices').json()
    mine = [x['value'] for x in known.get('devices') or [] if x.get('address') == '192.168.1.50']
    result('selection list: network and device', '192.168.1.0/24' in str(known.get('networks')) and mine and mine[0].startswith('device:'), str(known)[:600])
    filtered = lambda: (lambda x: 'Welcome' in x and 'bergfried' in x)(curl(browser + 'https://shop.example.test/page')[1])  # noqa: E731
    for who, good in (('user:nobody', False), (mine[0] if mine else '', True)):
        fw.post('/api/bergfried/htmlfilter/set', {'htmlfilter': {'clients': who}})
        fw.post('/api/bergfried/htmlfilter/reconfigure')
        result('HTML filter only for %s' % (who.split(':')[0] + (': nobody' if not good else '')), *until(lambda: (filtered() == good, filtered())))
    fw.post('/api/bergfried/htmlfilter/set', {'htmlfilter': {'clients': ''}})
    fw.post('/api/bergfried/htmlfilter/reconfigure')
    print('        HTML filter:', fw.get('/api/bergfried/htmlfilter/status').text[:2500], fw.run('tail -5 /var/log/squid/access.log; tail -5 /var/log/bergfried*/*.log 2>/dev/null')[1][-1500:], flush=True)
    if 'phishing' in fw.get('/api/bergfried/htmlfilter/get').json().get('htmlfilter', {}):
        fake = lambda: curl(browser + "-H 'Accept-Language: de' https://shop.example.test/fake/login")[1]  # noqa: E731
        noted = lambda: [x.get('detail') for x in fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 200, 'hours': 24, 'layer': 'url'}) if x.get('policy') == 'Fake sign-in pages']  # noqa: E731
        # asked again: the filter reads its settings within seconds, not at once
        result('fake sign-in page: only reported', *until(lambda: ('type="password"' in fake() and any('Netflix' in str(x) for x in noted()), noted()), 150))
        fw.post('/api/bergfried/htmlfilter/set', {'htmlfilter': {'phishing': 'warn'}})
        fw.post('/api/bergfried/htmlfilter/reconfigure')
        result('fake sign-in page: warning', *until(lambda: (lambda x: ('gefälschte Seite' in x and 'type="password"' not in x, x[-500:]))(fake())))
        result('the form is not sent', 'hello' not in curl(browser + "--data 'p=secret' https://shop.example.test/fake/send")[1])
        fw.post('/api/bergfried/htmlfilter/set', {'htmlfilter': {'phishing': 'report'}})
        fw.post('/api/bergfried/htmlfilter/reconfigure')
    # programs get an empty 403, browsers a page that explains it
    result('URL rule', *until(lambda: (lambda x: ('hello' not in x and x.endswith('403'), x[-200:]))(curl(browser + "-w '%{http_code}' https://shop.example.test/secret")[1])))
    result('the rest of the site', 'hello' in curl(tls + 'https://shop.example.test/public')[1])
    # single malicious addresses: the real lists, and one more for our own web server
    stats = lambda: fw.run("cat /var/db/bergfried-htmlfilter/stats/stats.json | tr ',' '\\n' | grep links; ls -l /var/db/bergfried-htmlfilter/links-* /var/db/bergfried/lists/threat/*links*; "  # noqa: E731
                           "ps -axo rss,command | grep '[b]ergfried-icapd'")[1][-900:]
    result('lists of malicious addresses', *until(lambda: (lambda x: (int((re.search(r'"links": ?(\d+)', x) or [0, 0])[1]) > 100000, x))(stats()), 240))
    fw.run("python3 -c \"import json,hashlib; b='/var/db/bergfried/lists/threat/malware-links'; t='shop.example.test/known/bad.exe\\n'+open(b+'.txt').read(); open(b+'.txt','w').write(t); "
           "m=json.load(open(b+'.json')); m.update(digest=hashlib.sha256(t.encode()).hexdigest()); json.dump(m,open(b+'.json','w'))\"")
    fw.post('/api/bergfried/service/reconfigure')
    result('malicious address', *until(lambda: (lambda x: ('hello' not in x and 'URLhaus' in x, x[-300:]))(curl(browser + 'https://shop.example.test/known/bad.exe')[1])))
    result('the same service, another address', 'hello' in curl(tls + 'https://shop.example.test/known/good')[1])
    result('trojan in decrypted traffic', *until(lambda: (lambda x: ('hello' not in x, x[-200:]))(curl(tls + '-A BlackSun https://shop.example.test/x', 15)[1]), 120))

    matrix('decrypted', names=True, trojan=True, decrypted=True)
    # the request inside is readable now, only ECH stays
    evasions(fw, 'decrypted', True, HIDDEN[2:])
    section('decryption, more')

    section('blocked although it would be decrypted')
    # pf translates before it filters: what goes to the web proxy must not go past these rules
    both = lambda: (curl(tls + 'https://shop.example.test/x', 6)[1][:5], curl('http://shop.example.test/x', 6)[1][:5])  # noqa: E731
    result('before', *until(lambda: (both() == ('hello', 'hello'), both())))
    server = fw.post('/api/bergfried/policy/add_object', {'object': {'enabled': '1', 'name': 'server', 'networks': '11.11.11.1/32'}})
    rule = fw.post('/api/bergfried/policy/add_policy', {'policy': {'enabled': '1', 'action': 'block', 'traffic': 'outbound', 'interfaces': 'lan', 'network': 'any', 'selectors': 'custom:' + server.get('uuid', ''), 'description': 'address'}})
    fw.post('/api/bergfried/service/reconfigure')
    result('policy with an address', *until(lambda: ('hello' not in both(), (both(), fw.run('pfctl -sn | grep "no rdr"; pfctl -sr | grep "Bergfried" | head; ls /var/db/bergfried/pf_tables')[1][-900:]))))
    fw.post('/api/bergfried/policy/del_policy/' + rule.get('uuid', ''))
    fw.post('/api/bergfried/service/reconfigure')
    result('allowed again', *until(lambda: (both() == ('hello', 'hello'), both())))
    fw.post('/api/bergfried/settings/set', {'bergfried': {'quarantine': {'enabled': '1', 'interfaces': 'lan', 'triggers': 'av', 'minutes': '600'}}})
    fw.post('/api/bergfried/service/reconfigure')
    fw.run("python3 -c \"import json,time; t=time.time(); json.dump({'192.168.1.50': {'since': t, 'until': t+36000, 'reason': 'test', 'user': None}}, open('/var/db/bergfried/quarantine.json','w'))\"; pfctl -t bergfried_quarantine -T add 192.168.1.50")
    result('quarantine', *until(lambda: ('hello' not in both(), (both(), fw.run('pfctl -t bergfried_quarantine -T show')[1])), 150))
    fw.post('/api/bergfried/events/release', {'address': '192.168.1.50'}, form=True, check=False)
    result('released', *until(lambda: (both() == ('hello', 'hello'), both())))
    fw.post('/api/bergfried/settings/set', {'bergfried': {'quarantine': {'enabled': '0'}}})
    fw.post('/api/bergfried/service/reconfigure')

    section('data loss prevention')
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

    section('cloud services')
    fw.post('/api/unbound/settings/addHostOverride', {'host': dict(host, hostname='www', domain='fromsmash.com')})
    fw.run('configctl unbound restart')
    fw.post('/api/bergfried/cloud/set', {'cloud': {'enabled': '1', 'approved': 'dropbox'}})
    fw.post('/api/bergfried/cloud/add_rule', {'rule': {'enabled': '1', 'name': 'Not approved', 'services': 'unapproved', 'activity': 'upload', 'action': 'block'}})
    fw.post('/api/bergfried/cloud/reconfigure')
    sh('head -c 200000 /dev/urandom > /tmp/file.bin')
    send = lambda name: curl(tls + "-F file=@/tmp/file.bin -w ' %%{http_code}' https://%s/upload" % name)[1][-120:]  # noqa: E731
    result('upload to a cloud service that is not approved', *until(lambda: (lambda x: (x.endswith('403'), x))(send('www.fromsmash.com'))))
    result('reading there', 'hello' in curl(tls + 'https://www.fromsmash.com/x')[1])
    result('upload to another site', 'received' in send('shop.example.test'))
    used = lambda: [x for x in fw.get('/api/bergfried/cloud/status').json().get('services') or [] if x['id'] == 'smash']  # noqa: E731
    result('table of the services in use', *until(lambda: (lambda x: (bool(x) and x[0]['blocked'] > 0, x))(used())))
    speed('IPS, decryption and content', tls=True)

    section('web application firewall')
    fw.post('/api/trust/cert/add', {'cert': {'action': 'import', 'descr': 'intern', 'crt_payload': certificate, 'prv_payload': key}})
    refid = [x['refid'] for x in fw.get('/api/trust/cert/search').json()['rows'] if x['descr'] == 'intern']
    fw.post('/api/bergfried/waf/set', {'waf': {'enabled': '1', 'interfaces': 'wan'}})
    web_site = fw.post('/api/bergfried/waf/add_site', {'site': {'enabled': '1', 'name': 'intern', 'hosts': 'intern.example.test', 'backend': 'http://192.168.1.50:8000',
                                                     'certificates': refid[0] if refid else '', 'mode': 'block', 'answers': 'block'}})
    fw.post('/api/bergfried/waf/reconfigure')
    outside = lambda path: sh("curl -sSk -m 15 --resolve intern.example.test:443:11.11.11.10 'https://intern.example.test/%s'" % path)[1]  # noqa: E731
    result('internal site from outside', *until(lambda: ('internal application' in outside(''), outside('')[-300:]), 120))
    result('internal site from outside, over IPv6', *until(lambda: (lambda x: ('internal application' in x, x[-300:]))(sh("curl -sSk -m 15 --resolve 'intern.example.test:443:[fd11::10]' https://intern.example.test/")[1])))
    result('attack on the internal site', 'internal application' not in outside('?q=%3Cscript%3Ealert(1)%3C/script%3E'), outside('?q=%3Cscript%3Ealert(1)%3C/script%3E')[-200:])

    broken = sh("curl -sSk -m 15 --resolve intern.example.test:443:11.11.11.10 -w ' %{http_code}' https://intern.example.test/broken.html")[1]
    result('message of the database in an answer', broken.endswith('403') and 'SQL syntax' not in broken, broken[-300:])

    section('sign-in in front of an internal site')
    fw.post('/api/bergfried/waf/set', {'waf': {'provider': 'custom', 'oidc_issuer': Provider.issuer, 'oidc_client': 'test-client', 'oidc_secret': 'test-secret'}})
    fw.post('/api/bergfried/waf/set_site/' + web_site.get('uuid', ''), {'site': {'login': '1', 'allow': 'user:max@example.com'}})
    fw.post('/api/bergfried/waf/reconfigure')

    def browse(jar, follow='-L'):
        return sh("curl -sSk %s -m 15 -c /tmp/jar%s -b /tmp/jar%s -H 'Accept: text/html' --resolve intern.example.test:443:11.11.11.10 --resolve shop.example.test:9443:11.11.11.1 "
                  "-w ' %%{http_code} %%{url_effective}' https://intern.example.test/" % (follow, jar, jar))[1]
    result('nobody gets in without a sign-in', *until(lambda: (lambda x: ('internal application' not in x and '302 https' in x, x[-300:]))(browse('0', '')), 120))
    result('signed in: the internal site', *(lambda x: ('internal application' in x and x.endswith('https://intern.example.test/'), x[-600:]))(browse('1')))
    result('and it stays that way', 'internal application' in browse('1', ''))
    Provider.user = 'eve@example.com'
    result('somebody else is signed in, but not allowed', *(lambda x: ('internal application' not in x, x[-300:]))(browse('2')))
    Provider.user = 'max@example.com'
    print('        %s' % fw.get('/api/bergfried/waf/status').text[:700], flush=True)
    fw.post('/api/bergfried/waf/set_site/' + web_site.get('uuid', ''), {'site': {'login': '0'}})
    fw.post('/api/bergfried/waf/reconfigure')

    section('vulnerabilities')
    token = re.search(r'X-CSRFToken", "([^"]+)"', fw.web.get(fw.site + '/ui/bergfried/', timeout=60).text)
    answer = fw.web.post(fw.site + '/api/bergfried/vulnerabilities/import', data=b'IP,CVE,Name,Severity\n192.168.1.50,CVE-2021-44228,Log4j,Critical\n', timeout=300,
                         headers={'X-CSRFToken': token.group(1) if token else '', 'Content-Type': 'application/octet-stream'})
    result('report of a scanner', '"findings":1' in answer.text.replace(' ', ''), answer.text[:300])
    found = fw.get('/api/bergfried/vulnerabilities/list').json()
    hole = ((found.get('hosts') or [{}])[0].get('findings') or [{}])[0]
    result('hole used by criminals, rule known', bool(hole.get('exploited')) and hole.get('cover') in ('block', 'alert', 'available'), found)

    section('data volume')
    # for a device, not for a network: it is found over the same way as a user
    fw.run('/usr/local/opnsense/scripts/bergfried/bergfried.py devices now')
    mine = [x['value'] for x in fw.get('/api/bergfried/devices/choices').json().get('devices') or [] if x.get('address') == '192.168.1.50']
    fw.post('/api/bergfried/quota/set', {'quota': {'enabled': '1'}})
    fw.post('/api/bergfried/quota/add_item', {'item': {'enabled': '1', 'name': 'test', 'limit': '20', 'period': 'day', 'action': 'block', 'users': ','.join(mine)}})
    fw.post('/api/bergfried/quota/reconfigure')
    status = lambda: fw.get('/api/bergfried/quota/status').json()  # noqa: E731
    result('counter in the firewall', *until(lambda: (lambda x: (bool(x.get('running')), x))(status())))
    # not the page that says why, that one comes instead
    page = lambda: 'hello' in client('curl -s -m 10 http://shop.example.test/x')[1] or 'hello' in curl(tls + 'https://shop.example.test/x', 10)[1]  # noqa: E731
    # the addresses are in the table after the next minute
    time.sleep(70)
    client('curl -s -m 60 -o /dev/null http://shop.example.test/40000000', 70)
    result('no internet after the limit', *until(lambda: (not page(), status().get('rows')), 150))
    result('the page that says why', *(lambda x: ('hello' not in x and len(x) > 100, x[:300]))(client('curl -s -m 10 http://shop.example.test/x')[1]))
    result('every device once', not [x for x in status().get('rows') or [] if '/' in x['who']], status().get('rows'))
    result('own network and DNS still work', bool(client('dig +short +time=5 @192.168.1.1 shop.example.test')[1]))
    fw.post('/api/bergfried/quota/set', {'quota': {'enabled': '0'}})
    fw.post('/api/bergfried/quota/reconfigure')
    result('internet again', *until(lambda: (page(), status())))

    section('afterwards')
    time.sleep(130)
    rows = fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 500, 'hours': 24})
    layers = {}
    for row in rows:
        layers[row.get('layer')] = layers.get(row.get('layer'), 0) + 1
    result('events', len(layers) > 2, layers)
    exceptions(fw)
    for item in fw.get('/api/bergfried/service/selftest').json().get('checks') or []:
        print('        self test, %s: %s, %s' % (item['name'], item['status'], item['detail']), flush=True)
        if item['status'] == 'fail':
            failed.append('self test, ' + item['name'])
    overview = fw.get('/api/bergfried/service/overview').json()
    result('memory of the services', len((overview.get('memory') or {}).get('services') or []) > 4, overview.get('memory'))
    print(json.dumps(overview)[:3000], flush=True)
    print(fw.run('top -b -o res 12 | cut -c1-100')[1], flush=True)


def exceptions(fw):
    """ something harmless was blocked: an exception from the event log, for a domain and for an address """
    if fw.get('/api/bergfried/events/exception/0').json().get('kind') != 'none':
        return print('        this version has no exceptions from the event log', flush=True)

    def entry(layer, name):
        found = [x for x in fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 500, 'hours': 24, 'layer': layer, 'action': 'block'}) if x.get('dst') == name]
        return bool(found), found[0]['id'] if found else 0
    look = lambda: client('dig +short +time=3 +tries=1 @192.168.1.1 www.tiktok.com')[1]  # noqa: E731
    before = look()
    # the logger of Unbound writes with the next request after ten seconds
    good, number = until(lambda: look() and entry('dns', 'www.tiktok.com'), 150)
    plan = fw.get('/api/bergfried/events/exception/%s' % number).json()
    result('exception for a domain: offered', good and before == '0.0.0.0' and plan.get('kind') == 'domain' and plan.get('value') == 'www.tiktok.com', (before, plan))
    answer = fw.post('/api/bergfried/events/exception/%s' % number, {'wide': '0'}, form=True)
    result('exception for a domain: works', *until(lambda: (lambda x: (bool(re.search(r'^[1-9]', x, re.M)), (x, answer)))(look()), 150))

    address = client('dig +short @192.168.1.1 shop.example.test')[1].split('\n')[-1]
    page = lambda: client('curl -s -m 6 http://shop.example.test/x')[1]  # noqa: E731
    made = fw.post('/api/bergfried/policy/addObject', {'object': {'enabled': '1', 'name': 'Wrong list', 'networks': address}})
    policy = fw.post('/api/bergfried/policy/addPolicy', {'policy': {'enabled': '1', 'sequence': '1', 'action': 'block', 'traffic': 'outbound', 'interfaces': 'lan', 'network': 'any',
                                                                    'selectors': 'custom:%s' % made.get('uuid'), 'log': '1', 'description': 'Wrong list'}})
    fw.post('/api/bergfried/service/reconfigure')
    result('address blocked by a list', *until(lambda: (lambda x: ('hello' not in x, x[:200]))(page())))
    good, number = until(lambda: entry('pf', address), 180)
    answer = fw.post('/api/bergfried/events/exception/%s' % number, {}, form=True) if good else 'no event'
    result('exception for an address: works', *until(lambda: (lambda x: ('hello' in x, (x[:200], answer)))(page())))
    fw.post('/api/bergfried/policy/delPolicy/%s' % policy.get('uuid'))
    fw.post('/api/bergfried/policy/delObject/%s' % made.get('uuid'))
    fw.post('/api/bergfried/settings/set', {'bergfried': {'general': {'allow_addresses': '', 'allowlist': ''}}})
    fw.post('/api/bergfried/service/reconfigure')
    result('blocked again without the exception', *until(lambda: (look() == '0.0.0.0', look()), 150))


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
    rows.append(('speed, ' + label, 'ℹ️', '; '.join(text)))
    print('        speed, %s: %s' % (label, '; '.join(text)), flush=True)


def install(fw, login=True):
    started = time.time()
    section('installation, firewall %d' % fw.number)
    if login:
        fw.login()
    print('%s, started in %d s' % (fw.run('opnsense-version; freebsd-version')[1].replace('\n', ', '), time.time() - started), flush=True)
    for _ in range(30):
        if fw.run('host -W 2 pkg.opnsense.org')[0] == 0:
            break
        time.sleep(4)
    result('internet', fw.run('fetch -qo /dev/null https://pkg.opnsense.org/')[0] == 0, fw.run('ifconfig vtnet1 | grep inet; df -h /')[1])
    # without the key pkg crashes, and GitHub does not always answer at once
    key = '/usr/local/etc/ssl/bergfried.pub'
    fw.run('for i in 1 2 3 4 5 6; do fetch -qo %s https://raw.githubusercontent.com/zwiebelchen/bergfried/main/keys/bergfried.pub && break; sleep 20; done' % key, 600)
    result('key of the repository', *(lambda x: ('BEGIN PUBLIC KEY' in x, x[-200:]))(fw.run('head -1 %s' % key)[1]))
    fw.run('printf \'bergfried: {\\n url: "https://zwiebelchen.github.io/bergfried/repo",\\n signature_type: "pubkey",\\n pubkey: '
           '"/usr/local/etc/ssl/bergfried.pub",\\n enabled: yes\\n}\\n\' > /usr/local/etc/pkg/repos/bergfried.conf')
    before = published()
    code, text = fw.run('pkg update -f 2>&1 | tail -5; pkg upgrade -y > /tmp/upgrade.log 2>&1; tail -3 /tmp/upgrade.log', 1800)
    print(text, flush=True)
    for _ in range(3):
        # a mirror that does not answer says nothing about the packages
        code, text = fw.run('pkg install -y os-bergfried-suite > /tmp/install.log 2>&1; R=$?; tail -15 /tmp/install.log; (exit $R)', 1800)
        if code == 0:
            break
        print('        once more: %s' % text[-300:], flush=True)
        time.sleep(20)
    result('installation of os-bergfried-suite', code == 0, text[-800:])
    if code:
        raise SystemExit('nothing to test without the packages')
    versions = fw.run('pkg info | grep -e bergfried -e geoblock -e "^opnsense-26"')[1]
    installed[1] = ', '.join(x.split()[0] for x in versions.splitlines() if x.strip())
    # a build that was published in the meantime: then nobody knows what this was
    installed[0] = before if before == published() else ''
    rows.append(('versions', 'ℹ️', installed[1]))
    print(versions, flush=True)


def host_run(command):
    done = subprocess.run(command, shell=True, capture_output=True, text=True)
    if done.returncode:
        print('        %s: %s' % (command[:80], done.stderr.strip()[:300]), flush=True)
    return done.stdout


def pair(image):
    """ central management and high availability """
    network()
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    ca = servers(folder)[0]
    second = Firewall(image, 2)
    second.login()
    # both start with the same address
    second.run("sed -i '' -e 's/192\\.168\\.1\\.1</192.168.1.3</' -e 's/<hostname>OPNsense/<hostname>second/' /conf/config.xml; rm -f /tmp/config.cache; configctl interface reconfigure lan; "
               "configctl webgui restart; sleep 5; ifconfig vtnet0 | grep inet")
    first = Firewall(image, 1)
    both = first, second
    try:
        first.login()
        for fw in both:
            install(fw, False)
            result('web login %d' % fw.number, fw.open_web())
        host = {'enabled': '1', 'domain': 'example.test', 'rr': 'A', 'server': '11.11.11.1', 'hostname': 'shop'}
        for fw in both:
            fw.post('/api/unbound/settings/addHostOverride', {'host': host})
            fw.post('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': 'Test CA', 'crt_payload': ca}})
            fw.run('configctl unbound restart')

        section('central management')
        access = second.post('/api/auth/user/add_api_key/root')
        mark = first.post('/api/bergfried/central/certificate', {'url': second.site}, form=True, check=False)
        first.post('/api/bergfried/central/add_firewall', {'firewall': {'enabled': '1', 'name': 'Second', 'url': second.site, 'key': access.get('key', ''), 'secret': access.get('secret', ''),
                                                                         'fingerprint': mark.get('fingerprint', mark.get('sha256', ''))}})
        first.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1'}}})
        second.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1'}}})
        rule = first.post('/api/bergfried/security/add_policy', {'security': {'enabled': '1', 'name': 'Everywhere', 'interfaces': 'lan', 'network': 'any', 'entries': 'app:tiktok=block'}})
        checked = first.post('/api/bergfried/central/check', check=False)
        result('check without changing anything', 'error' not in json.dumps(checked) and '"ok": true' in json.dumps(checked), checked)

        def push():
            before = len(first.get('/api/bergfried/central/status').json().get('versions') or [])
            first.post('/api/bergfried/central/push', {'version': 'new', 'comment': 'test'}, form=True, check=False)

            def finished():
                data = first.get('/api/bergfried/central/status').json()
                state = data.get('push') or {}
                done = len(data.get('versions') or []) > before and not state.get('running') and bool(state.get('results'))
                return done and all(x['ok'] for x in state['results']), json.dumps(data)[:900]
            return until(finished, 400)
        result('distribution', *push())
        blocked = lambda address: client('dig +short +time=3 +tries=1 @%s www.tiktok.com' % address)[1] == '0.0.0.0'  # noqa: E731
        result('the second firewall blocks', *until(lambda: (blocked(second.address), second.run('tail -3 /var/log/system/latest.log')[1])))
        settled = second.get('/api/bergfried/remote/status').json().get('distribution')
        result('confirmed by the central firewall', bool(settled) and not settled.get('pending'), settled)
        # only one downloads the lists: something new here has to arrive there without a download
        for fw in both:
            fw.post('/api/bergfried/settings/set', {'bergfried': {'threat': {'enabled': '1', 'outbound_interfaces': 'lan', 'lists': 'drop'}}})
            fw.post('/api/bergfried/service/reconfigure')
        print('        prepared: %s' % first.run("python3 -c \"import json,hashlib,time; b='/var/db/bergfried/lists/threat/drop'; t='203.0.112.0/24\\n'+open(b+'.txt').read(); open(b+'.txt','w').write(t); "
                  "m=json.load(open(b+'.json')); m.update(digest=hashlib.sha256(t.encode()).hexdigest(), last_success=time.time()); json.dump(m,open(b+'.json','w'))\"; configctl bergfried update")[1][-900:], flush=True)
        print('        given: %s' % first.run("cd /usr/local/opnsense/scripts/bergfried; python3 -c \"from lib.central import Central; from lib.share import Shared; c=Central('/var/db/bergfried'); print(c.lists, len(c.firewalls), list(Shared('/var/db/bergfried').offer()), c.give_lists('/var/db/bergfried'))\"; "
                  "cat /var/db/bergfried/lists/threat/drop.json")[1][-1500:], flush=True)
        result('the list of the central firewall', *until(lambda: ('203.0.112.0/24' in second.run('head -1 /var/db/bergfried/lists/threat/drop.txt')[1],
                                                                   second.run('cat /var/db/bergfried/lists/threat/drop.json; tail -2 /var/log/system/latest.log')[1])))
        first.post('/api/bergfried/security/del_policy/' + rule.get('uuid', ''))
        result('distribution of the removal', *push())
        result('the second firewall permits again', *until(lambda: (not blocked(second.address), '')))

        section('high availability')
        for fw, skew in ((first, '0'), (second, '100')):
            fw.post('/api/interfaces/vip_settings/addItem', {'vip': {'interface': 'lan', 'mode': 'carp', 'subnet': '192.168.1.254', 'subnet_bits': '24', 'password': 'test', 'vhid': '1',
                                                                    'advbase': '1', 'advskew': skew, 'descr': 'gateway'}})
            fw.post('/api/interfaces/vip_settings/reconfigure')
        client('ip route replace default via 192.168.1.254')
        items = first.get('/api/core/hasync/get').json()['hasync']['syncitems']
        wanted = [x for x in items if 'bergfried' in x]
        result('settings that are synchronised', len(wanted) >= 9, wanted)
        first.post('/api/core/hasync/set', {'hasync': {'synchronizetoip': second.site, 'username': 'root', 'password': 'opnsense', 'syncitems': ','.join(wanted)}})
        first.post('/api/bergfried/security/add_policy', {'security': {'enabled': '1', 'name': 'Everybody', 'interfaces': 'lan', 'network': 'any', 'entries': 'app:tiktok=block'}})
        first.post('/api/bergfried/service/reconfigure')
        state = lambda fw: fw.run('ifconfig vtnet0 | grep "vhid 1 "')[1]  # noqa: E731
        result('one is the master, one waits', *until(lambda: ('MASTER' in state(first) and 'BACKUP' in state(second), state(first) + ' / ' + state(second))))
        # what was applied less than a minute ago can not be told from what is new now
        time.sleep(70)
        first.run('/usr/local/etc/rc.filter_synchronize', 900)
        unapplied = lambda: second.get('/api/bergfried/service/overview').json().get('unapplied')  # noqa: E731
        result('the second one says that the settings are not applied yet', *until(lambda: (bool(unapplied()), unapplied()), 330))
        print(first.run('/usr/local/etc/rc.filter_synchronize restart_services', 900)[1][-600:], flush=True)
        # the button "Synchronize and reconfigure all" of OPNsense does the same
        result('the second one knows the policy', *until(lambda: (any(x['name'] == 'Everybody' for x in second.post_search('/api/bergfried/security/search_policy', {})), '')))
        result('and blocks', *until(lambda: (blocked(second.address), second.run('configctl bergfried status | cut -c1-300')[1]), 240))
        through = lambda: client("curl -s -m 3 -o /dev/null -w '%{http_code}' --resolve shop.example.test:80:11.11.11.1 http://shop.example.test/x")[1]  # noqa: E731
        result('internet through the virtual address', *until(lambda: (through() == '200', through())))

        section('what one firewall has learned')
        for fw in both:
            fw.post('/api/bergfried/settings/set', {'bergfried': {'quarantine': {'enabled': '1', 'interfaces': 'lan', 'triggers': 'av', 'minutes': '600'}}})
            fw.post('/api/bergfried/service/reconfigure')
        isolated = lambda fw: fw.run('pfctl -t bergfried_quarantine -T show')[1].split()  # noqa: E731
        # as if a virus had been found at a device that does not exist
        first.run("python3 -c \"import json,time; t=time.time(); json.dump({'192.168.1.77': {'since': t, 'until': t+36000, 'reason': 'test', 'user': None}}, open('/var/db/bergfried/quarantine.json','w'))\"; pfctl -t bergfried_quarantine -T add 192.168.1.77")
        result('isolated on both firewalls', *until(lambda: ('192.168.1.77' in isolated(first) and '192.168.1.77' in isolated(second), (isolated(first), isolated(second), first.run(
            'echo {} | /usr/local/opnsense/scripts/bergfried/peer.php; ls -l /var/db/bergfried/peer*')[1][-600:])), 240))
        second.post('/api/bergfried/events/release', {'address': '192.168.1.77'}, form=True, check=False)
        result('released on both firewalls', *until(lambda: ('192.168.1.77' not in isolated(first) + isolated(second), (isolated(first), isolated(second))), 240))

        def interruption(action, seconds):
            """ the longest time without the internet while something happens """
            times, end = [], [False]

            def ask():
                while not end[0]:
                    times.append((time.time(), through() == '200'))
                    time.sleep(0.5)
            asking = threading.Thread(target=ask, daemon=True)
            asking.start()
            action()
            time.sleep(seconds)
            end[0] = True
            asking.join(10)
            gap = longest = 0
            for (t0, _), (t1, good) in zip(times, times[1:]):
                gap = 0 if good else gap + t1 - t0
                longest = max(longest, gap)
            return longest

        section('to and fro')

        def flap():
            for _ in range(3):
                first.run('sysctl net.inet.carp.demotion=240')
                time.sleep(8)
                first.run('sysctl net.inet.carp.demotion=-240')
                time.sleep(8)
        longest = interruption(flap, 15)
        result('three failovers and back within a minute', longest < 15, 'longest interruption %.0f s' % longest)
        result('one is the master again', *until(lambda: ('MASTER' in state(first) and 'BACKUP' in state(second), state(first) + ' / ' + state(second))))

        section('split brain')
        # both firewalls live, but do not hear each other any more
        host_run('nft add table bridge split; nft "add chain bridge split forward { type filter hook forward priority 0; }"; nft add rule bridge split forward ether type ip ip protocol 112 drop')
        result('both think they are the master', *until(lambda: ('MASTER' in state(first) and 'MASTER' in state(second), state(first) + ' / ' + state(second)), 60))
        print('        internet meanwhile: %s' % ', '.join(through() for _ in range(5)), flush=True)
        result('the block goes on, whoever answers', blocked('192.168.1.254'))
        longest = interruption(lambda: host_run('nft delete table bridge split'), 30)
        result('they agree again', *until(lambda: ('MASTER' in state(first) and 'BACKUP' in state(second), state(first) + ' / ' + state(second)), 60))
        result('internet after the split brain', *until(lambda: (through() == '200', 'longest interruption %.0f s' % longest)))

        section('failure of the first firewall')
        first.console.terminate(True)
        failure = time.time()
        good, answer = until(lambda: (through() == '200', ''), 60)
        result('the first one fails', good, 'internet back after %.0f s' % (time.time() - failure))
        result('the block goes on', blocked('192.168.1.254'))

        section('the first firewall comes back after a power failure')
        times, stop = [], threading.Event()

        def watch():
            while not stop.is_set():
                times.append((time.time(), client("curl -s -m 2 -o /dev/null -w '%{http_code}' --resolve shop.example.test:80:11.11.11.1 http://shop.example.test/x")[1] == '200'))
                stop.wait(0.5)
        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        first.start()
        first.login()
        result('the first one is the master again', *until(lambda: ('MASTER' in state(first) and 'BACKUP' in state(second), state(first) + ' / ' + state(second)), 180))
        result('it blocks again', *until(lambda: (blocked(first.address), ''), 180))
        time.sleep(20)
        stop.set()
        watcher.join(10)
        gap = longest = 0
        for (t0, _), (t1, good) in zip(times, times[1:]):
            gap = 0 if good else gap + t1 - t0
            longest = max(longest, gap)
        result('no long interruption', longest < 15, 'longest interruption %.0f s in %d requests' % (longest, len(times)))
        section('load balancing: one part of the devices goes over the second firewall')
        # a second virtual address, for which the second firewall is the first one; the internet sees two addresses
        for fw, skew in ((first, '100'), (second, '0')):
            result('web login', fw.open_web())
            fw.post('/api/interfaces/vip_settings/addItem', {'vip': {'interface': 'lan', 'mode': 'carp', 'subnet': '192.168.1.253', 'subnet_bits': '24', 'password': 'test', 'vhid': '2',
                                                                    'advbase': '1', 'advskew': skew, 'descr': 'gateway of the second half'}})
            fw.post('/api/interfaces/vip_settings/reconfigure')
        other = lambda fw: fw.run('ifconfig vtnet0 | grep "vhid 2 "')[1]  # noqa: E731
        result('each one is the master of one address', *until(lambda: ('MASTER' in state(first) and 'BACKUP' in state(second) and 'BACKUP' in other(first) and 'MASTER' in other(second),
                                                                        (state(first), other(first), state(second), other(second)))))
        # the second half: another address of the same client, with a route of its own
        client('sh -c "ip addr add 192.168.1.60/24 dev eth0; ip route add default via 192.168.1.253 table 60; ip rule add from 192.168.1.60 table 60"')
        seen = lambda address: client('curl -s -m 3 --interface %s --resolve shop.example.test:80:11.11.11.1 http://shop.example.test/who' % address)[1]  # noqa: E731
        ways = lambda: (seen('192.168.1.50'), seen('192.168.1.60'))  # noqa: E731
        result('both halves use their own firewall', *until(lambda: (ways() == ('11.11.11.10', '11.11.11.12'), ways())))
        result('both block', *until(lambda: (blocked('192.168.1.254') and blocked('192.168.1.253'), '')))
        load = [client('curl -s -m 60 -o /dev/null -w "%%{speed_download}" --interface %s --resolve shop.example.test:80:11.11.11.1 http://shop.example.test/200000000' % x, 70)[1] for x in ('192.168.1.50', '192.168.1.60')]
        speeds, threads = {}, []
        for x in ('192.168.1.50', '192.168.1.60'):
            threads.append(threading.Thread(target=lambda x=x: speeds.update({x: client('curl -s -m 60 -o /dev/null -w "%%{speed_download}" --interface %s --resolve shop.example.test:80:11.11.11.1 http://shop.example.test/200000000' % x, 70)[1]})))
            threads[-1].start()
        for x in threads:
            x.join()
        print('        bytes per second, one after the other: %s, both at once: %s (all on one computer)' % (load, speeds), flush=True)
        quarantined = "python3 -c \"import json,time; t=time.time(); json.dump({'192.168.1.60': {'since': t, 'until': t+36000, 'reason': 'test', 'user': None}}, open('/var/db/bergfried/quarantine.json','w'))\"; pfctl -t bergfried_quarantine -T add 192.168.1.60"
        second.run(quarantined)
        result('isolated by the second firewall, the first one knows it', *until(lambda: ('192.168.1.60' in isolated(first), (isolated(first), isolated(second))), 240))
        first.post('/api/bergfried/events/release', {'address': '192.168.1.60'}, form=True, check=False)
        result('released on both firewalls again', *until(lambda: ('192.168.1.60' not in isolated(first) + isolated(second), (isolated(first), isolated(second))), 240))
        second.console.terminate(True)
        failure = time.time()
        good, answer = until(lambda: (ways() == ('11.11.11.10', '11.11.11.10'), ways()), 60)
        result('the second one fails, the first one takes all', good, '%s after %.0f s' % (answer, time.time() - failure))
        result('the block goes on for both halves', blocked('192.168.1.254') and blocked('192.168.1.253'))
        second.start()
        second.login()
        result('both share the work again', *until(lambda: (ways() == ('11.11.11.10', '11.11.11.12'), ways()), 240))

        result('web login after the power failure', first.open_web())
        checks = first.get('/api/bergfried/service/selftest').json().get('checks') or []
        result('self test after the power failure', bool(checks) and not [x for x in checks if x['status'] == 'fail'], '; '.join('%s: %s' % (x['name'], x['detail']) for x in checks if x['status'] == 'fail'))
    finally:
        for fw in both:
            fw.console.terminate(True)
    return bool(failed)


def main(image, minutes=0, broken=False):
    started = time.time()
    network()
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    material = servers(folder)
    fw = Firewall(image)
    try:
        install(fw)
        result('web login', fw.open_web())
        section('pages and settings')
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
        # a form is filled from "model.field": the settings have to be directly below the name
        for name in ('settings', 'tls', 'htmlfilter', 'dlp', 'cloud', 'sandbox', 'waf', 'yara', 'misp', 'identity', 'dpi', 'encdns', 'central'):
            answer = fw.get('/api/bergfried/%s/get' % name)
            model = 'bergfried' if name == 'settings' else name
            fields = answer.json().get(model, {}) if answer.status_code == 200 else {}
            result('form ' + name, bool(fields) and model not in fields, answer.text[:200])
        fw.run("""php -r 'require_once("config.inc"); require_once("util.inc"); $config["system"]["language"] = "de_DE"; write_config("test");'""")
        result('page in German', 'Was möchten Sie einrichten?' in fw.get('/ui/bergfried/assistant').text and 'Wer braucht den Speicher?' in fw.get('/ui/bergfried/overview').text)
        fw.run("""php -r 'require_once("config.inc"); require_once("util.inc"); $config["system"]["language"] = "en_US"; write_config("test");'""")
        protection(fw, *material)
        if minutes:
            soak(fw, minutes)
        if broken:
            update(fw)
            failures(fw)
        errors = fw.run('cat /tmp/PHP_errors.log /var/lib/php/tmp/PHP_errors.log 2>/dev/null | grep -v "^$" | sort | uniq -c | tail -20')[1]
        result('no errors of PHP', not errors, errors)
        errors = fw.run('grep -h -i -e traceback -e "bergfried.*error" -e "error.*bergfried" /var/log/configd/latest.log /var/log/system/latest.log | grep -v "download failed (HTTP Error 5" | cut -c1-300 | tail -20')[1]
        result('no errors in the log', not errors, errors)
        if broken:
            # last: what it does shows up in the logs
            storage(fw)
    finally:
        fw.console.terminate(True)
    print('%d s, %s' % (time.time() - started, 'FAILED: ' + ', '.join(failed) if failed else 'everything works'))
    return bool(failed)


# large and small sites with different servers: which ones break when everything is switched on?
SITES = ['www.wikipedia.org', 'www.heise.de', 'www.tagesschau.de', 'www.spiegel.de', 'www.zdf.de', 'www.bund.de', 'www.bahn.de', 'www.dhl.de', 'www.otto.de', 'www.amazon.de', 'www.ebay.de',
         'www.google.com', 'www.bing.com', 'duckduckgo.com', 'www.microsoft.com', 'www.apple.com', 'www.mozilla.org', 'github.com', 'stackoverflow.com', 'www.debian.org', 'ubuntu.com', 'www.python.org',
         'www.cloudflare.com', 'www.ikea.com', 'www.adac.de', 'www.wetter.com', 'www.openstreetmap.org', 'archive.org', 'www.reddit.com', 'www.linkedin.com', 'www.youtube.com', 'www.paypal.com']
SERVICES = ('suricata', 'squid', 'unbound', 'bergfried-icapd', 'bergfried-wafd', 'bergfried-dpid', 'dnsdist', 'clamd', 'c-icap', 'configd', 'lighttpd', 'php-cgi', 'syslog-ng', 'python3')


# what knows the firewall about the connection of the client with port $1?
EXPLAIN = r"""timeout 20 tcpdump -n -e -i pflog0 port $1 2>/dev/null | head -4 > /tmp/u1 &
timeout 20 tcpdump -n -i vtnet0 port $1 2>/dev/null | head -6 > /tmp/u2 &
timeout 20 tcpdump -n -i lo0 port $1 2>/dev/null | head -6 > /tmp/u3 &
echo states:; pfctl -ss -vv 2>/dev/null | grep -A3 "[:[]$1[^0-9]" | head -12
echo sockets:; netstat -an -p tcp | grep "[.]$1 " | head -5
echo queues:; netstat -Lan | grep 312
echo suricata:; tail -200000 /var/log/suricata/eve.json | grep -E "\"(src|dest)_port\":$1," | tail -4 | cut -c1-900
grep -E "[:]$1 " /var/log/suricata/fast.log 2>/dev/null | tail -3
sleep 21
echo pflog:; cat /tmp/u1; echo lan:; cat /tmp/u2; echo loopback:; cat /tmp/u3
"""


class Unanswered(threading.Thread):
    """ connections of the client whose first packet is not answered, seen at the client: number of tries per port """
    def __init__(self):
        super().__init__(daemon=True)
        self.tries, self.ready, self.told = {}, [], 0
        self.start()

    def run(self):
        # only SYN without ACK
        dump = subprocess.Popen(['ip', 'netns', 'exec', 'client', 'tcpdump', '-l', '-n', '-t', '-i', 'eth0', '(tcp[13] & 18 == 2) or (ip6 and tcp and ip6[53] & 18 == 2)'],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        for line in dump.stdout:
            found = re.match(r'IP6? (\S+)\.(\d+) > (\S+)\.(\d+):.* seq (\d+)', line)
            if found:
                # a port is used again with another number
                count = self.tries[found.groups()] = self.tries.get(found.groups(), 0) + 1
                if count == 4:
                    self.ready.append(found.groups())
                if len(self.tries) > 200000:
                    self.tries.clear()

    def explain(self, fw):
        """ while the client still tries: what knows the firewall about this connection? """
        while self.ready:
            source, port, target, service, _ = self.ready.pop(0)
            self.told += 1
            print('        unanswered: %s port %s to %s port %s' % (source, port, target, service), flush=True)
            if self.told > 12:
                continue
            text = fw.run('sh /tmp/explain.sh %s' % port)[1]
            print('\n'.join('          ' + x.rstrip() for x in text.splitlines()), flush=True)


# who answered? Squid names its own errors, Bergfried its own pages, everything else comes from the site
ANSWER = '%{http_code}|%header{x-amzn-waf-action}|%header{x-squid-error}|%header{x-bergfried}|%header{server}\\n'


def visit(name, run, options=''):
    """
    The start page of a site, as Firefox asks for it. IPv4: this lab has IPv6 addresses, but no IPv6 to the internet

    :param run: client (through the firewall) or sh (past it)
    :return: {code, waf, squid, bergfried, server, error}
    """
    text = run("curl -4 -sS -L %s -A 'Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0' -H 'Accept: text/html' -m 30 -o /dev/null -w '%s' https://%s/" % (options, ANSWER, name), 60)[1]
    first, _, error = text.partition('\n')
    part = first.split('|', 4)
    if len(part) < 5:
        part, error = ['000', '', '', '', ''], text
    return dict(zip(('code', 'waf', 'squid', 'bergfried', 'server'), (x.strip() for x in part)), error=error.strip()[-160:])


def reached(answer):
    """ an answer of the site, also when it wants to see a browser first, which curl is not """
    return not answer['error'] and (answer['code'] == '200' or (answer['code'], answer['waf']) == ('202', 'challenge'))


def judge(name, answer, ask, direct, wait=time.sleep):
    """
    A page did not come through the firewall. Is that a mistake of ours, or did the site stumble for a moment?

    :param ask: asks again through the firewall
    :param direct: asks past the firewall
    :return: (kind, text). "failed": only works past the firewall. "moment": the site itself answered with an error, and
             a little later the page comes. "": it does not work past the firewall either, some sites do not like curl
    """
    text = '%s from %s' % (answer['code'], 'Squid: ' + answer['squid'] if answer['squid'] else 'Bergfried: ' + answer['bergfried'] if answer['bergfried'] else
                           'nobody' if answer['code'] == '000' else 'the site, server "%s"' % answer['server'])
    text += ', ' + answer['error'] if answer['error'] else ''
    past = direct()
    if not reached(past):
        return '', text
    # never excused: an error of Squid, a page of Bergfried, no answer or half of one. All of this can be our fault
    if answer['squid'] or answer['bergfried'] or answer['error'] or answer['code'] == '000':
        return 'failed', text
    for seconds in (5, 20):
        wait(seconds)
        again = ask()
        if reached(again):
            return 'moment', text + ', fine %d s later' % seconds
    return 'failed', text + ', then %s' % again['code']


def soak(fw, minutes):
    """
    The same work for hours: does the memory grow, does a service die, does a page stop working? With reports of the
    policies in between, as administrators do it.
    """
    section('%d minutes of work' % minutes)
    end, started, samples, broken, work = time.time() + minutes * 60, time.time(), [], {}, {'requests': 0, 'failed': 0, 'megabytes': 0}
    lost, applied, unanswered, challenged, moments = [], [], Unanswered(), {}, {}
    # Suricata keeps blocking the addresses and ports of a connection that it blocked: the tests before this left many
    client('sysctl -qw net.ipv4.ip_local_port_range="10000 32000"')
    # in pieces, the console takes only short lines
    script = base64.b64encode(EXPLAIN.encode()).decode()
    for at in range(0, len(script), 200):
        fw.run("printf %%s '%s' %s /tmp/explain.b64" % (script[at:at + 200], '>>' if at else '>'))
    fw.run('openssl base64 -d -A -in /tmp/explain.b64 -out /tmp/explain.sh')
    tls = '--cacert /tmp/firewall.crt '

    def sample():
        text = fw.run("ps -ax -o pid= -o rss= -o etimes= -o comm=; echo ==; sysctl -n vm.stats.vm.v_free_count vm.stats.vm.v_inactive_count vm.stats.vm.v_laundry_count hw.pagesize; echo ==; swapinfo -k | tail -1; df -k / | tail -1; pfctl -si | grep 'current entries'")[1]
        processes, memory, rest = (text.split('==') + ['', ''])[:3]
        found = {}
        for line in processes.splitlines():
            part = line.split(None, 3)
            if len(part) == 4 and part[0].isdigit():
                name = next((x for x in SERVICES if part[3].startswith(x)), None)
                if name:
                    item = found.setdefault(name, {'mb': 0, 'age': 0})
                    item['mb'] += int(part[1]) / 1024
                    item['age'] = max(item['age'], int(part[2]))
        numbers = [int(x) for x in memory.split() if x.isdigit()]
        found['free'] = sum(numbers[:3]) * numbers[3] / 1048576 if len(numbers) == 4 else 0
        found['minute'], found['rest'] = (time.time() - started) / 60, ' '.join(rest.split())
        samples.append(found)
        print('        %4d min, free %d MB, %s' % (found['minute'], found['free'], ', '.join('%s %d' % (k, v['mb']) for k, v in found.items() if isinstance(v, dict))), flush=True)

    # 20 clients that never stop: pages, downloads, uploads, blocked names
    script = """import random, subprocess, sys, time
end, n, bad, size, why = time.time() + %d, 0, 0, 0, []
urls = ['https://shop.example.test/page'] * 6 + ['https://shop.example.test/%%d' %% x for x in (1000, 20000, 300000, 5000000)] + ['http://shop.example.test/100000']
while time.time() < end:
    url = random.choice(urls)
    extra = ['-F', 'a=' + 'x' * random.randint(10, 60000)] if random.random() < .1 else []
    done = subprocess.run(['curl', '-sS', '--cacert', '/tmp/firewall.crt', '-H', 'Accept: text/html', '-m', '60', '-o', '/dev/null', '-w', '%%{http_code} %%{size_download} %%{time_total} %%header{x-squid-error} %%header{server}', url] + extra, capture_output=True, text=True)
    error, done = done.stderr.strip()[:90], done.stdout.split()
    n += 1
    if len(done) < 2 or done[0] != '200' or error:
        bad += 1
        why.append('%%d|%%s|%%s|%%s|%%s' %% (time.time(), url.split('/', 3)[3] + (' upload' if extra else ''), done[0] if done else '', done[2] if len(done) > 2 else '', error or ' '.join(done[3:])))
    else:
        size += int(done[1])
    if random.random() < .05:
        subprocess.run(['curl', '-s', '-m', '2', '-o', '/dev/null', 'https://www.tiktok.com/'])
    time.sleep(random.random())
print(n, bad, size)
print('\\n'.join(why))
"""
    fw.run('sysctl debug.debugger_on_panic=0 kern.panic_reboot_wait_time=20; sysctl kern.version; ls -l /var/crash')
    sample()
    while time.time() < end:
        part = min(600, max(60, end - time.time()))
        with open('/tmp/worker.py', 'w') as handle:
            handle.write(script % part)
        workers = [subprocess.Popen(['ip', 'netns', 'exec', 'client', 'python3', '/tmp/worker.py'], stdout=subprocess.PIPE, text=True) for _ in range(20)]
        while any(x.poll() is None for x in workers):
            # Somebody has to read the console: when its buffer is full, QEMU stops the serial port, and the kernel
            # that waits there with a lock ends in "panic: spin lock held too long"
            for _ in range(12):
                fw.console.expect(pexpect.TIMEOUT, timeout=5)
                unanswered.explain(fw)
            for name in random.sample(SITES, 4):
                answer = visit(name, client, tls)
                if reached(answer):
                    if answer['waf']:
                        challenged[name] = challenged.get(name, 0) + 1
                    continue
                at = time.time()
                kind, text = judge(name, answer, lambda: visit(name, client, tls), lambda: visit(name, sh))
                if kind:
                    text = 'minute %d, %s UTC: %s' % ((at - started) / 60, time.strftime('%H:%M:%S', time.gmtime(at)), text)
                    print('        %s, %s: %s' % (name, kind, text), flush=True)
                    (broken if kind == 'failed' else moments).setdefault(name, []).append(text)
        for x in workers:
            answer = x.stdout.read().splitlines() or ['0 0 0']
            numbers = [int(y) for y in answer[0].split()]
            for line in filter(None, answer[1:]):
                moment, rest = line.split('|', 1)
                lost.append((int(moment) - started, rest))
            for key, value in zip(work, numbers):
                work[key] += value / 1e6 if key == 'megabytes' else value
        sample()
        # an administrator changes something every half an hour
        if len(samples) % 3 == 0:
            applied.append(time.time() - started)
            result('policies applied, minute %d' % samples[-1]['minute'], str(fw.post('/api/bergfried/service/reconfigure', check=False).get('status')).lower() == 'ok')
    rows.append(('work', 'ℹ️', '%(requests)d requests, %(failed)d failed, %(megabytes)d MB' % work))
    print('        %s' % work, flush=True)
    # when and why: together, for example while the policies are applied, or now and then?
    for moment, text in sorted(lost)[:150]:
        near = [x for x in applied if -5 <= moment - x <= 120]
        print('        failed at %7.1f min%s: %s' % (moment / 60, ', %d s after Apply' % (moment - near[-1]) if near else '', text), flush=True)
    result('requests that failed: less than 1 of 10000', work['failed'] * 10000 <= work['requests'], work)
    # once is an accident of the site, three times is not
    for name in [x for x in moments if len(moments[x]) >= 3]:
        broken.setdefault(name, []).extend(moments.pop(name))
    result('sites that only work past the firewall', not broken, broken)
    if moments:
        rows.append(('sites that answered with an error for a moment', 'ℹ️', moments))
        print('info    sites that answered with an error for a moment: %s' % moments, flush=True)
    if challenged:
        rows.append(('sites that asked curl for a browser', 'ℹ️', challenged))
        print('info    sites that asked curl for a browser: %s' % challenged, flush=True)
    # the first half an hour is warming up: caches are filled, lists are loaded
    later = [x for x in samples if x['minute'] >= min(40, minutes / 4)] or samples
    third = max(1, len(later) // 3)
    measured = sorted({k for x in samples for k, v in x.items() if isinstance(v, dict)})
    # until 28 December this list was empty and nobody noticed
    result('memory was measured for each service', {'suricata', 'squid', 'unbound', 'bergfried-icapd', 'clamd'} & set(measured) >= {'suricata', 'squid', 'unbound', 'bergfried-icapd'}, measured)
    for name in measured:
        have = [x[name]['mb'] for x in later if name in x]
        first, last = sum(have[:third]) / third, sum(have[-third:]) / third
        gone = [round(x['minute']) for x in samples if name not in x and name in samples[0]]
        young = [round(x['minute']) for before, x in zip(samples, samples[1:]) if name in x and name in before and x[name]['age'] < before[name]['age']]
        text = '%d MB, then %d MB (most %d)%s' % (first, last, max(have or [0]), ', started again at minute %s' % ', '.join(map(str, young)) if young else '')
        if name in ('php-cgi', 'python3'):
            # many short ones, only their sum is of interest
            rows.append(('memory, ' + name, 'ℹ️', text))
            continue
        result('memory, ' + name, not gone and last < first * 1.25 + 40, text + (', missing at minute %s' % gone if gone else ''))
    result('free memory', later[-1]['free'] > 300, '%d MB at first, %d MB at the end, %s' % (samples[0]['free'], samples[-1]['free'], samples[-1]['rest']))
    for item in fw.get('/api/bergfried/service/selftest').json().get('checks') or []:
        if item['status'] == 'fail':
            result('self test after the work, ' + item['name'], False, item['detail'])
    found = fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 500, 'hours': 24, 'layer': 'health'})
    result('no protection failed in between', not [x for x in found if x.get('action') == 'alert'], [(x.get('time'), x.get('detail')) for x in found][:8])
    with open('/tmp/soak.json', 'w') as handle:
        json.dump({'samples': samples, 'work': work, 'broken': broken, 'moments': moments}, handle)


# what is killed, name of the check that has to notice it, what a client gets meanwhile: page over HTTPS, download that is malware (EICAR)
# "open": arrives, "closed": does not arrive, None: no matter
FAILURES = (
    ('decryption (squid)', 'squid', 'TLS inspection', 'closed', 'closed', 'configctl proxy start'),
    ('malware scan (clamd)', 'clamd', 'Malware', None, 'closed', 'configctl clamav start'),
    ('ICAP service (c-icap)', 'c-icap', 'Malware', None, 'closed', 'configctl cicap start'),
    ('HTML filter (bergfried-icapd)', 'bergfried-icapd', 'HTML filter', 'open', 'closed', 'configctl bergfried_htmlfilter start'),
    ('intrusion prevention (suricata)', 'suricata', 'Intrusion prevention', None, 'closed', 'configctl ids start; configctl bergfried_htmlfilter inspect'),
    ('web application firewall (bergfried-wafd)', 'bergfried-wafd', 'Web application firewall', 'open', 'closed', 'configctl bergfried_waf start'),
    ('deep packet inspection (bergfried-dpid)', 'bergfried-dpid', 'Deep packet inspection', None, 'closed', 'configctl bergfried_dpi start'),
    ('name server (unbound)', 'unbound', 'DNS', None, None, 'configctl unbound start'))


def update(fw):
    """
    An earlier version goes back on with bergfried-rollback, and is updated while everything runs: do the blocks hold,
    are the settings still there, and is Suricata started again once and not more often?
    """
    section('update from an earlier version')

    def installed():
        found = re.search(r'^V=(\S+)', fw.run("echo V=$(pkg query %v os-bergfried)")[1], re.M)
        return found.group(1) if found else ''

    def suricata():
        """ process and its age """
        found = re.search(r'^S=(\d+) +(\d+)', fw.run("P=$(cat /var/run/suricata.pid); echo S=$P $(ps -o etimes= -p $P)")[1], re.M)
        return (int(found.group(1)), int(found.group(2))) if found else (0, 0)

    def other_port():
        """ :return: is QUIC to a blocked name on another port stopped? """
        found = evade('names', ADDRESSES['IPv4'], 'www.tiktok.com', 'shop.example.test', "'QUIC on another port'")
        return bool(found) and not list(found.values())[0][0], found

    def blocked():
        # Suricata alone, past the DNS, on a port that nothing decrypts
        code, text = client("curl -sSk -m 6 --resolve www.tiktok.com:8443:11.11.11.1 https://www.tiktok.com:8443/x")
        return 'hello' not in text, text[-120:]

    def policies():
        found = re.search(r'^H=(\w+)', fw.run("echo H=$(sed -n '/<Bergfried/,/<.Bergfried>/p' /conf/config.xml | grep -c uuid)")[1], re.M)
        return found.group(1) if found else ''
    now, settings = installed(), policies()
    text = fw.run('bergfried-rollback', 300)[1]
    earlier = [x for x in re.findall(r'^os-bergfried-(\d[\d.]*)\s*$', text, re.M) if x != now]
    # 0.80 and 0.81 are not to be used
    earlier = sorted(earlier, key=lambda x: [int(y) for y in x.split('.')], reverse=True)
    old = next((x for x in earlier if x not in ('0.80', '0.81')), '')
    result('an earlier version is there', bool(old), text[-600:])
    if not old:
        return
    text = fw.run('bergfried-rollback os-bergfried-' + old, 600)[1]
    result('back to ' + old, installed() == old, text[-900:])
    # as if the new version had never been here
    fw.run('rm -f /usr/local/etc/suricata/conf.d/bergfried-quic.yaml; configctl template reload OPNsense/IDS; configctl ids restart', 200)
    result('the earlier version blocks', *until(blocked, 200))
    rows.append(('QUIC on another port with ' + old, 'blocked' if other_port()[0] else 'passes', ''))
    process = suricata()[0]
    text = fw.run('pkg unlock -q -y os-bergfried; pkg upgrade -y > /tmp/upgrade.log 2>&1; tail -15 /tmp/upgrade.log', 1200)[1]
    result('updated to ' + now, installed() == now, text[-900:])
    result('the same policies after it', bool(settings) and policies() == settings, '%s, before %s' % (policies(), settings))
    result('still blocked after the update', *blocked())
    print('        Suricata after the update: %s' % ('the same process' if suricata()[0] == process else 'started again'), flush=True)
    began, gap = time.time(), []
    fw.post('/api/bergfried/service/reconfigure')
    while time.time() - began < 90:
        if not blocked()[0]:
            gap.append(time.time() - began)
        time.sleep(1)
    process_after = suricata()
    result('Suricata started again after Apply', process_after[0] not in (0, process), '%s, before %s' % (process_after, process))
    rows.append(('blocked name passes while Suricata starts', 'ℹ️', 'from second %d to %d after Apply' % (gap[0], gap[-1]) if gap else 'not seen'))
    print('        blocked name passes after Apply: %s' % ('second %d to %d' % (gap[0], gap[-1]) if gap else 'not seen'), flush=True)
    result('blocked again', *until(blocked, 120))
    result('QUIC on another port is blocked after the update', *until(other_port, 60))
    fw.post('/api/bergfried/service/reconfigure')
    time.sleep(60)
    result('no other start with the next Apply', suricata()[0] == process_after[0], '%s, before %s' % (suricata(), process_after))
    result('normal page after the update', *until(lambda: (lambda x: ('hello' in x, x[-160:]))(client('curl -sS -m 10 --cacert /tmp/firewall.crt https://shop.example.test/x', 20)[1]), 120))
    fw.open_web()


def failures(fw):
    """ every service dies once: is it noticed, what passes meanwhile, does it come back? Then there is no memory left. """
    section('failures')
    # without a look at the certificate: also what goes past the inspection has to be seen
    tls = '-k --resolve shop.example.test:443:11.11.11.1 '
    # the monitoring is silent for ten minutes after a start
    started = [int(x) for x in re.findall(r'\d{9,}', fw.run('sysctl -n kern.boottime; date +%s')[1])]
    time.sleep(max(0, 640 - (started[-1] - started[0])))

    def pids(name):
        return set(fw.run("pgrep -x '%s' || pgrep -f 'sbin/%s'" % (name, name))[1].split())

    def alerts():
        return [x for x in fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 500, 'hours': 24, 'layer': 'health'})]

    def page():
        return client('curl -s %s -m 8 -o /dev/null -w "%%{http_code}" https://shop.example.test/page' % tls, 20)[1][-3:] == '200'

    def malware():
        return 'EICAR-STANDARD' in client('curl -s %s -m 8 https://shop.example.test/eicar' % tls, 20)[1]
    result('page before', page())
    fw.post('/api/bergfried/tls/setup', {'legal': '1', 'proxy': '1', 'malware': '1'}, form=True)
    # ClamAV has to fetch and load its signatures first
    scans = until(lambda: (not malware(), ''), 900)[0]
    result('malware is stopped before', scans)
    result('page with the malware scan', *until(lambda: (page(), '')))
    # deep packet inspection: only runs when a policy needs it
    fw.post('/api/bergfried/security/add_policy', {'security': {'enabled': '1', 'name': 'No P2P', 'interfaces': 'lan', 'network': 'any', 'entries': 'dpi:bittorrent=block', 'log': '1'}})
    fw.post('/api/bergfried/dpi/set', {'dpi': {'enabled': '1'}})
    fw.post('/api/bergfried/dpi/reconfigure')

    def dpi():
        # messages of the kernel appear between the lines of the console
        found = re.search(r'^\{"started".*\}\s*$', fw.run('cat /var/db/bergfried/dpi_stats.json')[1], re.M)
        return json.loads(found.group(0)) if found else {}
    result('deep packet inspection recognises its own test', *until(lambda: (lambda x: (bool(x.get('probe')) and all(y['open'] for y in x['interfaces']), str(x)[:600]))(dpi()), 150))
    for what, name, _, _, wanted_malware, _ in FAILURES:
        before, old = len(alerts()), pids(name)
        if not old:
            result(what, False, 'does not run')
            continue
        fw.run('kill -9 %s' % ' '.join(old))
        began, passed, infected, tries, back, healthy = time.time(), 0, 0, 0, None, None
        # it has to come back by itself (lib/services.py): the watchdog looks once a minute, ClamAV loads its signatures for another one
        while time.time() - began < 330 and not healthy:
            tries += 1
            good, bad = page(), malware()
            passed, infected = passed + good, infected + bad
            now = pids(name)
            if back is None and now and now != old:
                back = round(time.time() - began)
            if back is not None and good and not bad:
                healthy = round(time.time() - began)
            time.sleep(4)
        text = 'runs again after %s s, everything works after %s s, meanwhile page %d and malware %d of %d times' % (back, healthy, passed, infected, tries)
        rows.append(('failure, ' + what, 'ℹ️', text))
        print('        %s: %s; %s' % (what, text, '; '.join(x['detail'] for x in alerts()[:max(0, len(alerts()) - before)])), flush=True)
        result('comes back by itself: ' + what, bool(healthy), (text, fw.run('ps ax -o pid,etime,command | grep -e clamd -e c-icap -e squid -e suricata -e bergfried | grep -v grep | cut -c1-150; tail -5 /var/log/squid/cache.log')[1][-1800:]))
        if wanted_malware == 'closed':
            result('no malware comes through: ' + what, infected == 0, text)
        if not healthy:
            # one failure must not be the reason of the next one
            for command in ('clamav', 'cicap', 'proxy', 'ids', 'unbound'):
                fw.run('configctl %s restart' % command)
            fw.run('configctl bergfried_htmlfilter restart; configctl bergfried_waf start')
            until(lambda: (page() and not malware(), ''), 240)

    # the process is there, but does nothing any more: only its own test shows it
    old = pids('bergfried-dpid')
    fw.run('kill -STOP %s' % ' '.join(old or ['0']))
    began = time.time()
    back = until(lambda: (bool(pids('bergfried-dpid') - old) and time.time() - float(dpi().get('probe') or 0) < 90, ''), 600)[0]
    result('deep packet inspection that hangs is started again', bool(old) and back, 'after %d s; %s' % (time.time() - began, '; '.join(x['detail'] for x in alerts()[:2])))

    section('no memory left')
    before, services = len(alerts()), {x: pids(x) for x in ('suricata', 'squid', 'clamd', 'bergfried-icapd', 'bergfried-wafd', 'unbound', 'lighttpd', 'configd.py')}
    fw.run("cat > /tmp/hog.py <<'EOF'\nimport time\nblocks = []\nend = time.time() + 150\nwhile time.time() < end:\n    try:\n        blocks.append(bytearray(b'x' * (32 << 20)))\n    except MemoryError:\n        pass\n    time.sleep(.2)\nEOF\n(python3 /tmp/hog.py > /dev/null 2>&1 &)")
    time.sleep(170)
    dead = [k for k, v in services.items() if v and not (pids(k) & v)]
    text = fw.run('dmesg | grep -i -e "was killed" -e "out of swap" | tail -8')[1]
    rows.append(('no memory left', 'ℹ️', 'ended: %s; %s' % (', '.join(dead) or 'nothing of ours', ' '.join(text.split())[:400])))
    print('        ended: %s\n%s' % (dead, text), flush=True)
    result('the firewall still answers', fw.get('/ui/bergfried/overview').status_code == 200)
    result('works again by itself', *until(lambda: (all(pids(x) for x in dead) and page() and not malware(), (dead, len(alerts()) - before, [x['detail'] for x in alerts()[:4]])), 400))



def storage(fw):
    """ damaged files, a power failure in the middle of the work, no space on the disk """
    tls = '-k --resolve shop.example.test:443:11.11.11.1 '
    state = '/var/db/bergfried/'

    def page():
        return client('curl -s %s -m 8 -o /dev/null -w "%%{http_code}" https://shop.example.test/page' % tls, 20)[1][-3:] == '200'

    def malware():
        return 'EICAR-STANDARD' in client('curl -s %s -m 8 https://shop.example.test/eicar' % tls, 20)[1]

    def name():
        return client('dig +short +time=3 +tries=1 @192.168.1.1 www.tiktok.com')[1].strip() in ('0.0.0.0', '')

    def rules():
        found = re.findall(r'^(\d+)\s*$', fw.run("pfctl -sr | grep -c -i bergfried")[1], re.M)
        return int(found[-1]) if found else 0

    def messages(text):
        return [x['detail'] for x in fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 500, 'hours': 2, 'layer': 'health'}) if text in x['detail']]

    def tracebacks():
        return fw.run('grep -h -i -A12 traceback /var/log/configd/latest.log /var/log/system/latest.log | cut -c1-200 | tail -40')[1]

    def works():
        return (page() and not malware() and name(), 'page %s, malware stopped %s, name blocked %s' % (page(), not malware(), name()))
    section('damaged files')
    before, crashes = rules(), tracebacks()
    result('everything works before', *until(works, 300))
    damage = ("cd %s; for i in events.db incidents.db pf_rules.json dns_policies.json quarantine.txt; do head -c 9000 /dev/zero > $i; done; "
              "head -c 200 /usr/local/etc/bergfried/policy.json > /tmp/cut; cp /tmp/cut /usr/local/etc/bergfried/policy.json; cd /" % state)
    fw.run(damage)
    began = time.time()
    good, _ = until(lambda: (bool(messages('Stored files')), ''), 200)
    result('damaged files are replaced and reported', good, 'after %d s: %s' % (time.time() - began, messages('Stored files')))
    result('the message names the event log', *until(lambda: ('events.db' in str(messages('Stored files')), messages('Stored files')), 150))
    result('works with them', *until(works, 200))
    result('the same rules as before', rules() == before, '%d, before %d' % (rules(), before))

    section('power failure')
    fw.run(damage + '; sync')
    fw.console.terminate(True)
    fw.start()
    fw.login()
    result('rules are loaded after the start', *until(lambda: (rules() >= before * .8, '%d, before %d' % (rules(), before)), 120))
    fw.open_web()
    result('works again after a power failure', *until(works, 900))
    result('and tells what was damaged', *until(lambda: (len(messages('Stored files')) >= 1, messages('Stored files')), 200))
    result('the same rules as before the power failure', *until(lambda: (rules() == before, '%d, before %d' % (rules(), before)), 200))

    # after a start the logger of Unbound may be missing, and Unbound is restarted for it: not while the disk fills up
    calm = "grep -c '\"DNS statistics\": {[^}]*\"count\": 0' %shealth.json" % state
    for _ in range(2):
        result('statistics of Unbound', *until(lambda: (bool(re.search(r'^1\s*$', fw.run(calm)[1], re.M)), fw.run('pgrep -lf logger.py; ls -l /var/unbound/data %sdamaged' % state)[1]), 400))
        time.sleep(70)
    if 'statistics of Unbound' in failed:
        print(fw.run('grep -h -i -e logg -e error -e traceback -e duckdb -e python /var/log/resolver/latest.log | cut -c1-300 | tail -30; grep -h -i "of Unbound" /var/log/system/latest.log | cut -c1-300 | tail -5; '
                     'rm -f /tmp/log; (timeout -k 5 20 su -m unbound -c "/usr/local/opnsense/scripts/unbound/logger.py") 2>&1 | tail -15')[1], flush=True)
    print(fw.run('ls /var/db/bergfried/damaged')[1], flush=True)
    section('no space on the disk')
    print(fw.run('df -h / /var/log /tmp; dd if=/dev/zero of=/var/db/fill bs=1m; dd if=/dev/zero of=/var/db/fill2 bs=512; df -h /', 900)[1], flush=True)
    end, bad, seen = time.time() + 300, [], [0, 0]
    while time.time() < end:
        # c-icap puts every file on the disk before ClamAV sees it: no space, no scan, and then the page stays away as chosen
        good, seen = (not malware(), name()), [seen[0] + page(), seen[1] + 1]
        if not all(good):
            if not bad:
                print(fw.run('pgrep -lx unbound; grep -h -i -e unbound -e health -e killed /var/log/system/latest.log /var/log/configd/latest.log | cut -c1-220 | tail -30')[1], flush=True)
            bad.append('%s: malware stopped %s, name blocked %s' % ((time.strftime('%H:%M:%S'),) + good))
        time.sleep(15)
    result('no malware and no blocked name without space', not bad, bad)
    rows.append(('without space, blocked when the malware scan fails', 'ℹ️', 'page %d of %d times' % tuple(seen)))
    print('        page %d of %d times' % tuple(seen), client('curl -s %s -m 8 https://shop.example.test/page | sed "s/<[^>]*>//g" | grep -v "^ *$" | tail -12' % tls, 20)[1], flush=True)
    print(fw.run('configctl bergfried compile; df -h /; tail -5 /var/log/system/latest.log | cut -c1-200')[1], flush=True)
    text = fw.run('configctl bergfried compile')[1]
    result('Apply works or names the reason', 'No space left' in text or re.search(r'^OK ', text, re.M), text[-300:])
    result('the same rules without space', rules() == before, '%d, before %d' % (rules(), before))
    text = fw.run('cat %shealth.json' % state)[1]
    result('no space is noticed', 'the event log drops old events' in text, text[:600])
    fw.run('rm /var/db/fill /var/db/fill2')
    result('works with space again', *until(works, 300))
    result('the event log goes on', *until(lambda: (bool(fw.post_search('/api/bergfried/events/search', {'current': 1, 'rowCount': 5, 'hours': 1})), ''), 200))
    fw.post('/api/bergfried/service/reconfigure')
    result('the same rules in the end', *until(lambda: (rules() == before, '%d, before %d' % (rules(), before)), 120))
    fw.post('/api/bergfried/tls/set', {'tls': {'fail_closed': 'proxy'}})
    fw.post('/api/bergfried/tls/reconfigure')
    result('works before the second time', *until(works, 300))
    fw.run('dd if=/dev/zero of=/var/db/fill bs=1m; dd if=/dev/zero of=/var/db/fill2 bs=512', 900)
    result('no space, the malware scan may fail: pages arrive', *until(lambda: (page() and page() and page(), client('curl -s %s -m 8 https://shop.example.test/page | sed "s/<[^>]*>//g" | grep -v "^ *$" | tail -9' % tls, 20)[1][-500:]), 180))
    fw.run('rm /var/db/fill /var/db/fill2')
    fw.post('/api/bergfried/tls/set', {'tls': {'fail_closed': 'proxy,malware'}})
    fw.post('/api/bergfried/tls/reconfigure')
    result('everything works in the end', *until(works, 300))
    result('no crash of a program', tracebacks() == crashes or not tracebacks(), tracebacks())


def look(image):
    """ the parts between client and server for IPv4 and IPv6, to find out why something does not work """
    network()
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    material = servers(folder)
    fw = Firewall(image)

    def show(command, on=None):
        print('---- %s\n%s' % (command, (on or fw.run)(command)[1][-6000:]), flush=True)
    try:
        install(fw)
        fw.open_web()
        ipv6(fw)
        fw.post('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': 'Test CA', 'crt_payload': material[0]}})
        fw.run('configctl system trust configure')
        fw.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1', 'sni_layer': '1'}}})
        fw.post('/api/bergfried/security/add_policy', {'security': {'enabled': '1', 'name': 'Devices', 'interfaces': 'lan', 'network': 'any', 'entries': 'app:tiktok=block', 'log': '1'}})
        fw.post('/api/ids/settings/set', {'ids': {'general': {'enabled': '1', 'mode': 'netmap', 'interfaces': 'lan'}}})
        fw.post('/api/ids/service/reconfigure')
        fw.post('/api/bergfried/service/reconfigure')
        time.sleep(30)
        matrix('IPS', names=True)
        fw.post('/api/bergfried/tls/set', {'tls': {'enabled': '1', 'legal_ack': '1', 'interfaces': 'lan'}})
        fw.post('/api/bergfried/tls/setup', {'legal': '1', 'proxy': '1', 'malware': '0'}, form=True)
        time.sleep(20)
        fetch = "curl -sS -m 5 --resolve 'shop.example.test:80:[fd11::1]' http://shop.example.test/x"
        show(fetch, client)
        show('pfctl -vvsr | grep -A3 -i -e skip -e "on lo0" | head -20; pfctl -sI -v | grep -A1 lo0 | head; sysctl net.inet6.ip6.forwarding net.inet6.ip6.redirect net.pf; ifconfig lo0; route -6 get ::1; cp /tmp/rules.debug /tmp/r0')
        # where can a redirection of IPv6 go to?
        fw.run('ifconfig lo0 inet6 fd62:6572:6766::1 prefixlen 128 alias')
        for target in ('::1', 'fd00:1::1', 'fd62:6572:6766::1'):
            fw.run('(nc -6 -l -k %s 3999 > /tmp/nc 2>&1 & echo $! > /tmp/nc.pid)' % target)
            fw.run("sed 's/-> ::1 port 3128/-> %s port 3999/' /tmp/r0 > /tmp/r1; pfctl -f /tmp/r1; pfctl -F states; netstat -sp ip6 | grep scope" % target)
            show(fetch, client)
            show('grep "port 3999" /tmp/r1; echo target %s: $(head -c 60 /tmp/nc); pfctl -ss | grep 3999; netstat -sp ip6 | grep "scope rules"; kill $(cat /tmp/nc.pid)' % target)
        fw.run('pfctl -f /tmp/r0')
        fw.post('/api/bergfried/settings/set', {'bergfried': {'enforce': {'enabled': '1', 'interfaces': 'lan'}}})
        fw.post('/api/bergfried/service/reconfigure')
        show('dig +time=3 +tries=1 @fd11::1 www.example.org AAAA', client)
        show('pfctl -sn | grep domain; sockstat -l6 | grep unbound | head -4; grep -h -i "interface" /var/unbound/unbound.conf | head -20')
    finally:
        fw.console.terminate(True)
    return False


def more(image, only_dns=False):
    """ parts that need a firewall of their own: YARA and checksums, encrypted DNS, deep packet inspection """
    network()
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    ca, certificate, key = servers(folder)
    open('/tmp/internet.crt', 'w').write(ca)
    fw = Firewall(image)
    try:
        install(fw)
        result('web login', fw.open_web())
        for name in ('shop', 'intern'):
            fw.post('/api/unbound/settings/addHostOverride', {'host': {'enabled': '1', 'domain': 'example.test', 'rr': 'A', 'server': '11.11.11.1', 'hostname': name}})
        fw.run('configctl unbound restart')
        fw.post('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': 'Test CA', 'crt_payload': ca}})
        fw.run('configctl system trust configure')
        fw.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1'}}})
        fw.post('/api/bergfried/security/add_policy', {'security': {'enabled': '1', 'name': 'Devices', 'interfaces': 'lan', 'network': 'any', 'entries': 'app:tiktok=block,dpi:bittorrent=block', 'log': '1'}})
        fw.post('/api/bergfried/service/reconfigure')

        section('encrypted DNS')
        fw.post('/api/trust/cert/add', {'cert': {'action': 'import', 'descr': 'intern', 'crt_payload': certificate, 'prv_payload': key}})
        refid = [x['refid'] for x in fw.get('/api/trust/cert/search').json()['rows'] if x['descr'] == 'intern']
        fw.post('/api/bergfried/encdns/set', {'encdns': {'enabled': '1', 'interfaces': 'lan', 'doq': '1', 'doh3': '1', 'certificate': (refid or [''])[0]}})
        fw.post('/api/bergfried/encdns/reconfigure')

        def ask(question):
            text = client('/opt/quic/bin/python %s 192.168.1.1 shop.example.test /tmp/internet.crt %s' % (os.path.join(HERE, 'encdns-query.py'), question), 60)[1]
            return dict(x.split('=', 1) for x in text.splitlines() if re.match(r'Do\w+=', x))
        until(lambda: (ask('shop.example.test').get('DoT') == '11.11.11.1', ''), 120)
        print('---- encrypted DNS\n%s\n%s\n%s' % (fw.run('sockstat -l | grep -e 853 -e 4443; cat /usr/local/etc/unbound.opnsense.d/*ergfried*; ls -l /var/unbound/bergfried_encdns*; pfctl -sr | grep -e 853 -e 4443; '
                                                         'configctl bergfried_encdns status; tail -5 /var/log/resolver/latest.log')[1][-5000:],
                                                 client("sh -c 'echo | timeout 8 openssl s_client -connect 192.168.1.1:853 -servername shop.example.test 2>&1 | head -30'", 20)[1][-1500:],
                                                 client('dig +short +time=3 @192.168.1.1 shop.example.test')[1]), flush=True)
        good, bad = ask('shop.example.test'), ask('www.tiktok.com')
        for way in ('DoT', 'DoH', 'DoH3', 'DoQ'):
            result('%s: answer' % way, good.get(way) == '11.11.11.1', (good, fw.run('sockstat -l | grep -e unbound -e 853 -e 4443; tail -5 /var/log/resolver/latest.log')[1][-1200:]))
            result('%s: a policy blocks' % way, bad.get(way) in ('0.0.0.0', 'nothing'), bad)

        if only_dns:
            return bool(failed)
        section('deep packet inspection')
        fw.post('/api/bergfried/dpi/set', {'dpi': {'enabled': '1', 'in_path': '1'}})
        fw.post('/api/bergfried/dpi/reconfigure')
        fw.post('/api/bergfried/service/reconfigure')
        peer = threading.Thread(target=torrent, daemon=True)
        peer.start()
        talk = lambda kind: client('python3 -c "%s"' % (  # noqa: E731
            "import socket;s=socket.create_connection(('11.11.11.1',6881),5);s.settimeout(5);h=b'%s';n=0\n"
            "for i in range(12):\n  s.sendall(h);d=s.recv(999);n+=len(d)>0\nprint('through',n)" % (
                kind)), 60)[1][-200:]
        hello = "\\x13BitTorrent protocol'+b'\\0'*8+b'a'*20+b'-TR3000-abcdefghijkl"
        result('something else passes', 'through 12' in talk('hello world, nothing special'), talk('hello world, nothing special'))
        result('BitTorrent is recognised and blocked', *until(lambda: (lambda x: ('through 12' not in x, x))(talk(hello)), 90))
        print('        DPI:', fw.get('/api/bergfried/dpi/stats').text[:900], fw.run('ipfw list | head -8; cat /var/db/bergfried/dpi_stats.json | cut -c1-600')[1][-1500:], flush=True)

        section('YARA and checksums')
        fw.post('/api/bergfried/tls/set', {'tls': {'enabled': '1', 'legal_ack': '1', 'interfaces': 'lan'}})
        fw.post('/api/bergfried/tls/setup', {'legal': '1', 'proxy': '1', 'malware': '1'}, form=True)
        open('/tmp/firewall.crt', 'w').write(fw.get('/api/bergfried/tls/ca').text)
        load = lambda path: client('curl -s --cacert /tmp/firewall.crt -m 15 https://shop.example.test' + path, 30)[1]  # noqa: E731
        result('malware scan', *until(lambda: (load('/x').startswith('hello') and 'EICAR-STANDARD' not in load('/eicar'), fw.get('/api/bergfried/tls/status').text[:600]), 900))
        result('before: the files arrive', *until(lambda: ('bergfried-yara-test' in load('/yara') and load('/known').startswith('hello'), (load('/yara')[:200], load('/known')[:200])), 120))
        rule = 'rule bergfried_test { strings: $a = "bergfried-yara-test" condition: $a }'
        fw.post('/api/bergfried/yara/set', {'yara': {'enabled': '1', 'public': '1', 'rules': rule, 'hashes': '1', 'hash_sources': 'eset,sigbase',
                                                      'hash_block': hashlib.sha256(b'hello from /known').hexdigest() + ' test'}})
        fw.post('/api/bergfried/yara/reconfigure')
        print('---- ClamAV itself\n' + fw.run("printf 'MZ bergfried-yara-test' > /tmp/y1; printf 'hello from /known' > /tmp/y2; chmod 644 /tmp/y1 /tmp/y2; for i in 1 2 3 4 5 6; do clamdscan --fdpass --no-summary /tmp/y1 /tmp/y2; sleep 20; done; "
                                                "ls -lt /var/db/clamav | head; clamdscan --reload; echo reload $?; grep -v '^#' /usr/local/etc/clamd.conf | grep .; tail -15 /var/log/clamav/clamd.log", 600)[1][-6000:], flush=True)
        result('own YARA rule', *until(lambda: ('bergfried-yara-test' not in load('/yara?%d' % time.time()), (load('/yara')[:100], fw.get('/api/bergfried/yara/status').text[:900])), 300))
        own = until(lambda: (not load('/known').startswith('hello'), (load('/known')[:100], fw.get('/api/bergfried/yara/status').text[:900])), 120)
        if not own[0]:
            print('---- why not\n%s\n%s\n%s' % (
                client('curl -si --cacert /tmp/firewall.crt -m 15 https://shop.example.test/known; echo; echo; curl -si -H "Cache-Control: no-cache" --cacert /tmp/firewall.crt -m 15 https://shop.example.test/known', 40)[1][:3000],
                fw.run('c-icap-client -i ::1 -p 1344 -s avscan -f /tmp/y2 -v 2>&1 | head -60; tail -5 /var/log/c-icap/*.log', 60)[1][-3000:],
                fw.run('grep -v "^#" /usr/local/etc/c-icap/virus_scan.conf; grep -n -i -e icap -e refresh_pattern -e "^cache" /usr/local/etc/squid/squid.conf; clamdscan --fdpass --no-summary /tmp/y2', 60)[1][-3000:]), flush=True)
        result('own checksum', *own)
        result('everything else still arrives', load('/x').startswith('hello') and load('/3000000')[:10] != '', load('/x')[:100])
        print('        YARA:', fw.get('/api/bergfried/yara/status').text[:1200], fw.run('top -b -o res 8 | tail -9')[1], flush=True)
        errors = fw.run('grep -h -i -e traceback -e "bergfried.*error" -e "error.*bergfried" /var/log/configd/latest.log /var/log/system/latest.log | grep -v "download failed (HTTP Error 5" | cut -c1-300 | tail -20')[1]
        result('no errors in the log', not errors, errors)
    finally:
        fw.console.terminate(True)
    return bool(failed)


def torrent():
    """ the other side: sends back what it gets """
    server = socket.create_server(('11.11.11.1', 6881))

    def serve(connection):
        with connection:
            try:
                while True:
                    data = connection.recv(999)
                    if not data:
                        return
                    connection.sendall(data)
            except OSError:
                pass
    while True:
        threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()


def volume(image):
    """ only the data volume, with everything that shows why it does not count """
    network()
    folder = tempfile.mkdtemp()
    os.chmod(folder, 0o755)
    material = servers(folder)
    fw = Firewall(image)

    def show(command, on=None):
        print('---- %s\n%s' % (command, (on or fw.run)(command)[1][-5000:]), flush=True)
    try:
        install(fw)
        fw.open_web()
        fw.post('/api/unbound/settings/addHostOverride', {'host': {'enabled': '1', 'domain': 'example.test', 'rr': 'A', 'server': '11.11.11.1', 'hostname': 'shop'}})
        fw.run('configctl unbound restart')
        fw.post('/api/bergfried/settings/set', {'bergfried': {'general': {'enabled': '1'}}})
        fw.post('/api/bergfried/service/reconfigure')
        for proxy in (False, True):
            if proxy:
                fw.post('/api/trust/ca/add', {'ca': {'action': 'existing', 'descr': 'Test CA', 'crt_payload': material[0]}})
                fw.run('configctl system trust configure')
                fw.post('/api/bergfried/tls/set', {'tls': {'enabled': '1', 'legal_ack': '1', 'interfaces': 'lan'}})
                fw.post('/api/bergfried/tls/setup', {'legal': '1', 'proxy': '1', 'malware': '0'}, form=True)
                time.sleep(20)
            fw.post('/api/bergfried/quota/set', {'quota': {'enabled': '1'}})
            if not proxy:
                item = fw.post('/api/bergfried/quota/add_item', {'item': {'enabled': '1', 'name': 'test', 'limit': '200', 'period': 'day', 'action': 'block', 'networks': '192.168.1.0/24'}})
            fw.post('/api/bergfried/quota/reconfigure')
            time.sleep(70)
            section('with the proxy' if proxy else 'without the proxy')
            show("curl -s -m 60 -o /dev/null -w '%{http_code} %{size_download}\\n' http://shop.example.test/40000000", client)
            show('grep -n -e bergfried_quota -e "^rdr" -e "^anchor" /tmp/rules.debug | head -20; pfctl -sn | head -20; pfctl -sr | head -12')
            show('pfctl -a bergfried_quota -vvsn; pfctl -a bergfried_quota -vvsr | grep -v -e Inserted -e Source')
            show('for t in usage inside near over; do echo $t; pfctl -a bergfried_quota -t $t -T show -v | head -30; done')
            show('sqlite3 /var/db/bergfried/usage.db "select * from usage; select * from last" 2>&1; pfctl -vvss | grep -A3 192.168.1 | head -20; configctl bergfried quota | cut -c1-1500')
        section('nothing left')
        fetch = lambda url: client('curl -sk -m 8 ' + url, 15)[1]  # noqa: E731
        both = lambda: (fetch('http://shop.example.test/x'), fetch('https://shop.example.test/x'))  # noqa: E731
        result('before', all('hello' in x for x in both()), both())
        fw.run('/usr/local/opnsense/scripts/bergfried/bergfried.py devices now')
        fw.post('/api/bergfried/quota/reconfigure')
        client('curl -s -m 60 -o /dev/null http://shop.example.test/40000000', 70)
        used = lambda: [x['day'] for x in fw.get('/api/bergfried/quota/status').json().get('rows') or []]  # noqa: E731
        result('the download is counted', *until(lambda: (any(sum(x) > 35e6 for x in used()), used()), 200))
        fw.post('/api/bergfried/quota/set_item/' + item.get('uuid', ''), {'item': {'limit': '20'}})
        fw.post('/api/bergfried/quota/reconfigure')
        good, answer = until(lambda: (not any('hello' in x for x in both()), both()), 200)
        result('no internet after the limit', good, answer)
        result('the page that says why', len(fetch('http://shop.example.test/x')) > 100, fetch('http://shop.example.test/x')[:600])
        result('no new download', client('curl -sk -m 8 -o /dev/null https://shop.example.test/40000000', 15)[0] != 0)
        result('name server and own network', '11.11.11.1' in client('dig +short +time=5 @192.168.1.1 shop.example.test')[1])
        if not good:
            show('pfctl -a bergfried_quota -t over -T show; pfctl -t bergfried_over -T show; pfctl -t bergfried_near -T show; pfctl -sn; pfctl -a bergfried_quota -vvsr; pfctl -vvss | grep -A3 192.168.1.50 | tail -12; ls -l /var/db/bergfried/quota*; configctl bergfried quota | cut -c1-1500')
        fw.post('/api/bergfried/quota/set_item/' + item.get('uuid', ''), {'item': {'limit': '20000'}})
        fw.post('/api/bergfried/quota/reconfigure')
        result('internet again', *until(lambda: (all('hello' in x for x in both()), both()), 200))
    finally:
        fw.console.terminate(True)
    return bool(failed)


if __name__ == '__main__':
    if sys.argv[1] == 'pump':
        sys.exit(pump(sys.argv[2:]))
    try:
        what = sys.argv[2] if len(sys.argv) > 2 else ''
        code = main(sys.argv[1], int(sys.argv[3])) if what == 'soak' else {'pair': pair, 'ipv6': look, 'quota': volume, 'more': more, 'doq': lambda x: more(x, True), 'failures': lambda x: main(x, broken=True)}.get(what, main)(sys.argv[1])
    finally:
        report()
    sys.exit(code)
