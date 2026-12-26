"""
Web application firewall: the real daemon in front of a web server.

BERGFRIED_WAFD is the daemon with Coraza. Without it a build with a simple
stand-in for the engine (go build -tags nowaf) tests everything around it.
"""
import base64
import http.client
import http.server
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense', 'scripts', 'bergfried'))
# both plugins put their files into one directory on the firewall
import lib  # noqa: E402
lib.__path__.append(os.path.join(HERE, '..', '..', 'bergfried-identity', 'src', 'opnsense', 'scripts', 'bergfried', 'lib'))

import waf  # noqa: E402
from lib.events import Collector  # noqa: E402
from lib.health import Health  # noqa: E402
from lib.selftest import SelfTest  # noqa: E402

REAL = os.environ.get('BERGFRIED_WAFD')
ATTACK = '/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20'
SCRIPT = '/?q=%3Cscript%3Ealert(1)%3C/script%3E'


@pytest.fixture(scope='session')
def daemon(tmp_path_factory):
    if REAL:
        return REAL
    if not shutil.which('go'):
        pytest.skip('neither BERGFRIED_WAFD nor go')
    target = str(tmp_path_factory.mktemp('wafd') / 'wafd')
    subprocess.run(['go', 'build', '-buildvcs=false', '-tags', 'nowaf', '-o', target, '.'], cwd=os.path.join(HERE, '..', 'contrib'), check=True)
    return target


def openssl(*args, cwd):
    subprocess.run(['openssl', *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope='session')
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp('pki')
    for name, subject in (('root', '/CN=Root'), ('mid', '/CN=Intermediate'), ('web', '/CN=www.example.com')):
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', subject, cwd=d)
    (d / 'ca.ext').write_text('basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign\n')
    (d / 'web.ext').write_text('subjectAltName=DNS:www.example.com,DNS:*.cloud.example.com,DNS:logon.example.com,DNS:localhost\n')
    openssl('x509', '-req', '-in', 'root.csr', '-signkey', 'root.key', '-days', '60', '-extfile', 'ca.ext', '-out', 'root.crt', cwd=d)
    openssl('x509', '-req', '-in', 'mid.csr', '-CA', 'root.crt', '-CAkey', 'root.key', '-CAcreateserial', '-days', '60', '-extfile', 'ca.ext', '-out', 'mid.crt', cwd=d)
    openssl('x509', '-req', '-in', 'web.csr', '-CA', 'mid.crt', '-CAkey', 'mid.key', '-CAcreateserial', '-days', '60', '-extfile', 'web.ext', '-out', 'web.crt', cwd=d)
    return d


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        size, body = int(self.headers.get('Content-Length') or 0), b''
        while len(body) < size:
            part = self.rfile.read(min(65536, size - len(body)))
            if not part:
                return
            body += part
        if self.headers.get('Transfer-Encoding') == 'chunked':
            while True:
                n = int(self.rfile.readline(), 16)
                body += self.rfile.read(n)
                self.rfile.readline()
                if not n:
                    break
        Web.seen.append((self.command, self.path, dict((k.lower(), v) for k, v in self.headers.items()), len(body)))
        if self.headers.get('Upgrade') == 'websocket':
            self.wfile.write(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
            self.wfile.flush()
            self.wfile.write(self.connection.recv(100).upper())
            self.close_connection = True
            return
        answer = b'hello from ' + self.headers['Host'].encode()
        if self.path.startswith('/broken'):
            answer = b'<html><body>' + b'<p>text</p>' * 2000 + b"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1</body></html>"
        if self.path.startswith('/big'):
            answer = b'<p>page</p>' * 200000
        self.send_response(200)
        if self.path.startswith(('/broken', '/big')):
            self.send_header('Content-Type', 'text/html; charset=utf-8' if 'json' not in self.path else 'application/json')
        self.send_header('Alt-Svc', 'h3=":443"')
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_PROPFIND = do_GET


def free():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@pytest.fixture(scope='session')
def web(pki):
    result = {}
    for scheme in ('http', 'https'):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Web)
        if scheme == 'https':
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pki / 'web.crt', pki / 'web.key')
            context.sni_callback = lambda sock, name, ctx: Web.seen.append(('SNI', name))
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        result[scheme] = server.server_address[1]
    return result


class Waf:
    def __init__(self, daemon, pki, web, tmp_path, sites, **more):
        self.ports = {'https': free(), 'http': free()}
        self.dir, self.pki = tmp_path, pki
        self.config = {
            'https': ['127.0.0.1:%d' % self.ports['https']], 'http': ['127.0.0.1:%d' % self.ports['http']], 'user': '',
            'events': str(tmp_path / 'events.jsonl'), 'stats': str(tmp_path / 'stats.json'),
            'certificates': [{'name': 'web', 'cert': (pki / 'web.crt').read_text() + (pki / 'mid.crt').read_text(), 'key': (pki / 'web.key').read_text()}],
            'sites': [dict({'id': x['name'], 'backend': 'https://127.0.0.1:%d' % web['https'], 'http_backend': 'http://127.0.0.1:%d' % web['http'],
                            'block': True, 'paranoia': 1, 'inspect_bytes': 1 << 20, 'exceptions': []}, **x) for x in sites]}
        self.config.update(more)
        (tmp_path / 'wafd.json').write_text(json.dumps(self.config))
        self.process = subprocess.Popen([daemon, '-c', str(tmp_path / 'wafd.json')], stderr=subprocess.PIPE, text=True,
                                        env=dict(os.environ, SSL_CERT_FILE=str(pki / 'root.crt'), NO_PROXY='*'))
        for _ in range(600):
            try:
                socket.create_connection(('127.0.0.1', self.ports['https']), 1).close()
                break
            except OSError:
                assert self.process.poll() is None, self.process.stderr.read()
                time.sleep(0.1)

    def stop(self):
        self.process.terminate()
        self.process.wait(10)

    def connect(self, name='www.example.com'):
        context = ssl.create_default_context(cafile=str(self.pki / 'root.crt'))
        sock = socket.create_connection(('127.0.0.1', self.ports['https']), 10)
        return context.wrap_socket(sock, server_hostname=name)

    def ask(self, path='/', host='www.example.com', method='GET', body=None, headers=None, plain=False):
        """ (status, headers, body) """
        connection = http.client.HTTPConnection('127.0.0.1', self.ports['http'], timeout=20)
        if not plain:
            connection.sock = self.connect(host if host.endswith('example.com') else 'www.example.com')
        connection.request(method, path, body, dict({'Host': host, 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*'}, **(headers or {})))
        answer = connection.getresponse()
        return answer.status, answer.headers, answer.read()

    def events(self):
        file = self.dir / 'events.jsonl'
        return [json.loads(x) for x in file.read_text().splitlines()]


@pytest.fixture()
def start(daemon, pki, web, tmp_path):
    running = []

    def run(*sites, **more):
        Web.seen.clear()
        running.append(Waf(daemon, pki, web, tmp_path, sites, **more))
        return running[-1]
    yield run
    for x in running:
        x.stop()


SITE = {'name': 'Shop', 'hosts': ['www.example.com', '*.cloud.example.com']}


def requests():
    return [x for x in Web.seen if x[0] != 'SNI']


def test_harmless_and_attack(start):
    waf_ = start(SITE)
    status, headers, body = waf_.ask('/index.html?q=hallo+welt', headers={'X-Forwarded-For': '1.2.3.4', 'X-Real-IP': '1.2.3.4', 'Forwarded': 'for=1.2.3.4'})
    assert (status, body) == (200, b'hello from www.example.com')
    # HTTP/3 would go past us
    assert 'Alt-Svc' not in headers
    # the name the client asked for, also in TLS; its address and not what it claims
    assert Web.seen[0] == ('SNI', 'www.example.com')
    seen = requests()[0][2]
    assert (seen['x-forwarded-for'], seen['x-real-ip'], seen['x-forwarded-proto']) == ('127.0.0.1', '127.0.0.1', 'https') and 'forwarded' not in seen
    assert waf_.events() == []
    for path in (ATTACK, SCRIPT):
        assert waf_.ask(path)[0] == 403
    assert waf_.ask('/login', method='POST', body="user=a&pw=1' UNION SELECT password FROM users--",
                    headers={'Content-Type': 'application/x-www-form-urlencoded'})[0] == 403
    assert len(requests()) == 1
    events = waf_.events()
    assert [(x['action'], x['host'], x['src'], x['path']) for x in events] == [
        ('block', 'www.example.com', '127.0.0.1', '/')] * 2 + [('block', 'www.example.com', '127.0.0.1', '/login')]
    assert events[0]['rules'][0]['id'] >= 910000 and 'password' not in json.dumps(events)


def test_only_report(start):
    waf_ = start(dict(SITE, block=False))
    assert waf_.ask(ATTACK)[0] == 200
    assert len(requests()) == 1 and [x['action'] for x in waf_.events()] == ['alert']


@pytest.mark.parametrize('answers', ['', 'report', 'block'])
def test_answers(start, answers):
    """ what the web server sends back: a message of the database is a gift for an attacker """
    waf_ = start(dict(SITE, answers=answers))
    status, _, body = waf_.ask('/broken', headers={'Accept-Encoding': 'gzip'})
    if answers == 'block':
        assert status == 403 and b'SQL syntax' not in body and b'<html>' in body
    else:
        assert status == 200 and body.endswith(b'line 1</body></html>') and len(body) > 22000
    events = waf_.events()
    assert [(x['action'], x['path']) for x in events] == ([] if not answers else [('alert' if answers == 'report' else 'block', '/broken')])
    if answers:
        assert all(950000 <= x['id'] < 959000 for x in events[0]['rules']) and events[0]['rules']
        # unpacked, otherwise nobody can look into it
        assert 'accept-encoding' not in requests()[-1][2]
    # ordinary pages arrive complete, also beyond what is looked at, and data of programs is left alone
    assert waf_.ask('/')[2] == b'hello from www.example.com' and len(waf_.ask('/big')[2]) == 2200000
    assert waf_.ask('/broken.json')[0] == 200 and waf_.ask('/broken', method='HEAD')[0] == 200
    # attacks in the request are still found
    assert waf_.ask(ATTACK)[0] == 403


def test_answers_only_reported_with_the_site(start):
    waf_ = start(dict(SITE, answers='block', block=False))
    assert waf_.ask('/broken')[0] == 200 and waf_.events()[0]['action'] == 'alert'


def test_exceptions(start):
    rules = sorted({x['id'] for x in _rules(start)})
    waf_ = start(dict(SITE, exceptions=['%d /shop/' % x for x in rules]), {'name': 'Free', 'hosts': ['a.cloud.example.com'], 'exceptions': [str(x) for x in rules]})
    assert waf_.ask('/shop/' + ATTACK[1:])[0] == 200
    assert waf_.ask('/other/' + ATTACK[1:])[0] == 403
    # the exact name wins over *.cloud.example.com
    assert waf_.ask('/other/' + ATTACK[1:], host='a.cloud.example.com')[0] == 200
    assert waf_.ask(ATTACK, host='b.cloud.example.com')[0] == 403


def _rules(start):
    waf_ = start(SITE)
    waf_.ask(ATTACK)
    found = waf_.events()[-1]['rules']
    waf_.stop()
    return found


def test_names(start):
    waf_ = start(SITE)
    assert waf_.ask(host='other.example')[0] == 421
    assert waf_.ask(host='x.cloud.example.com:443')[0] == 200
    assert not [x for x in requests() if 'other' in str(x)]


def test_uploads(start):
    """ what is beyond the limit passes, complete and unchanged in length """
    waf_ = start(dict(SITE, inspect_bytes=65536))
    data = b'x' * 5_000_000
    assert waf_.ask('/upload', method='PUT', body=data, headers={'Content-Type': 'application/octet-stream'})[0] == 200
    assert requests()[-1][3] == len(data)
    # without a length
    assert waf_.ask('/upload', method='POST', body=iter([b'y' * 100_000] * 5), headers={'Content-Type': 'application/octet-stream'})[0] == 200
    assert requests()[-1][3] == 500_000


ORDINARY = [
    ('Nextcloud, list', 'PROPFIND', '/remote.php/dav/files/anna/', 'application/xml; charset=utf-8',
     b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getlastmodified/><d:getetag/></d:prop></d:propfind>'),
    ('Nextcloud, upload', 'PUT', '/remote.php/dav/files/anna/Bilder/Urlaub%202026.jpg', 'image/jpeg', bytes(range(256)) * 50),
    ('Nextcloud, login', 'POST', '/index.php/login', 'application/x-www-form-urlencoded', b'user=anna&password=Xy7%21abc&timezone=Europe%2FBerlin&requesttoken=ab%2Bcd%3D%3D'),
    ('calendar', 'PUT', '/remote.php/dav/calendars/anna/personal/1.ics', 'text/calendar', b'BEGIN:VCALENDAR\r\nSUMMARY:Zahnarzt\r\nEND:VCALENDAR\r\n'),
    ('Git, fetch', 'GET', '/group/project.git/info/refs?service=git-upload-pack', None, None),
    ('Git, push', 'POST', '/group/project.git/git-receive-pack', 'application/x-git-receive-pack-request', b'00a8' + bytes(range(256)) * 20),
    ('container image', 'PATCH', '/v2/app/blobs/uploads/5f2c?_state=abc', 'application/octet-stream', bytes(range(256)) * 200),
    ('container manifest', 'PUT', '/v2/app/manifests/latest', 'application/vnd.oci.image.manifest.v1+json', b'{"schemaVersion":2,"layers":[]}'),
    ('REST', 'POST', '/api/v4/projects/7/issues', 'application/json', '{"title":"Öffnungszeiten ändern","description":"Bitte bis Freitag, danke!","labels":["web"]}'.encode()),
    ('REST, delete', 'DELETE', '/api/v4/projects/7/issues/3', None, None),
    ('wiki page', 'POST', '/bin/save/Main/Start', 'application/x-www-form-urlencoded', b'title=Start&content=Willkommen+im+Wiki.+Hier+steht+alles+zur+Firma.&action_save=Speichern'),
    ('search', 'GET', '/suche?q=Stra%C3%9Fe+und+Hausnummer&seite=2&sort=name-asc', None, None),
    ('page with cookies', 'GET', '/dashboard', None, None),
]


@pytest.mark.skipif(not REAL, reason='needs the real engine')
def test_ordinary_requests(start):
    """ no false alarm for what common applications send """
    waf_ = start(SITE)
    wrong = []
    for name, method, path, kind, body in ORDINARY:
        headers = {'Content-Type': kind} if kind else {}
        if name == 'page with cookies':
            headers['Cookie'] = 'session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123; theme=dark; consent=%7B%22ads%22%3Afalse%7D'
        try:
            status = waf_.ask(path, method=method, body=body, headers=headers)[0]
        except OSError as exc:
            status = exc
        if status != 200:
            wrong.append((name, status, [x['rules'] for x in waf_.events()[-1:]]))
    assert not wrong, json.dumps(wrong, default=str)
    for path in ('/.git/config', '/shop/.git/info/refs', '/group/project.git/config', '/.env'):
        assert waf_.ask(path)[0] == 403, path
    # a file does not open the door for everything: address, other types and unclear ones are still checked
    form = b"a=1' UNION SELECT password FROM users-- "
    for path, headers in ((ATTACK, {'Content-Type': 'image/png'}), ('/', {}), ('/', {'Content-Type': 'image/svg+xml'}), ('/', {'Content-Type': 'text/plain'})):
        assert waf_.ask(path, method='POST', body=form, headers=headers)[0] == 403, headers


def test_speed(start):
    waf_ = start(SITE)
    connection = http.client.HTTPConnection('127.0.0.1')
    connection.sock = waf_.connect()
    begin = time.time()
    for _ in range(200):
        connection.request('GET', '/index.html?q=hallo+welt', headers={'Host': 'www.example.com', 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*', 'Cookie': 'session=0123456789abcdef'})
        assert connection.getresponse().read()
    took = (time.time() - begin) / 200 * 1000
    print('%.1f ms per request, web server included' % took)
    assert took < 100


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE'), reason='PHP or OPNSENSE_CORE missing')
def test_model(tmp_path, pki):
    """ the settings with the original classes of OPNsense """
    tree = tmp_path / 'opnsense'
    shutil.copytree(os.path.join(os.environ['OPNSENSE_CORE'], 'src', 'opnsense', 'mvc'), tree / 'mvc')
    shutil.copytree(os.path.join(HERE, '..', 'src', 'opnsense', 'mvc'), tree / 'mvc', dirs_exist_ok=True)
    (tmp_path / 'config.xml').write_text(config(pki).replace('<site uuid="u-2"><enabled>0</enabled><name>Off</name></site>', '').replace('<OPNsense>', '<interfaces><wan><if>vtnet0</if><enable>1</enable><descr>WAN</descr></wan><lan><if>vtnet1</if>'
                                                                 '<enable>1</enable><descr>LAN</descr></lan></interfaces><OPNsense>'))
    result = subprocess.run(['php', os.path.join(HERE, 'model_harness.php'), str(tree), str(tmp_path)], capture_output=True, text=True)
    answer = json.loads(result.stdout or '{}')
    assert answer.get('stored') == [], result.stdout + result.stderr
    good = {'name': 'Intranet', 'hosts': '*', 'backend': 'http://web.example.com:8080', 'certificates': 'w', 'exceptions': '942100,942100 /a/b'}
    cases = [(good, []), (dict(good, hosts='*.example.com,example.com'), []), (dict(good, backend='https://[fd00::1]:8443'), []),
             (dict(good, hosts='a b'), ['hosts']), (dict(good, hosts='192.168.1.1'), ['hosts']), (dict(good, backend='192.168.1.1'), ['backend']),
             (dict(good, backend='http://x/path'), ['backend']), (dict(good, certificates='zz'), ['certificates']), (dict(good, certificates=''), ['certificates']),
             (dict(good, login='1', allow='user:max@example.com,group:Team A', login_exempt='192.168.1.0/24,10.0.0.1', login_open='/api/hook/'), []),
             (dict(good, allow='max'), ['allow']), (dict(good, login_open='/'), ['login_open']), (dict(good, login_exempt='any'), ['login_exempt']),
             (dict(good, login_hours='0'), ['login_hours']), (dict(good, exceptions='12'), ['exceptions']), (dict(good, exceptions='942100 /a"b'), ['exceptions'])]
    for site, wrong in cases:
        result = subprocess.run(['php', os.path.join(HERE, 'model_harness.php'), str(tree), str(tmp_path), json.dumps(site)], capture_output=True, text=True)
        answer = json.loads(result.stdout or '{}')
        assert answer.get('new') == wrong, (site, result.stdout, result.stderr)
        assert answer['defaults'] == ['1', 'detect', '1', '1024', '0']


def test_websocket(start):
    waf_ = start(SITE)
    sock = waf_.connect()
    sock.sendall(b'GET /ws HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
                 b'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGVzdA==\r\n\r\n')
    text = b''
    while b'\r\n\r\n' not in text:
        text += sock.recv(1000)
    assert text.startswith(b'HTTP/1.1 101')
    sock.sendall(b'hello')
    assert sock.recv(100) == b'HELLO'


def test_plain_http(start):
    waf_ = start(SITE)
    status, headers, _ = waf_.ask('/a?b=c', plain=True)
    assert (status, headers['Location']) == (308, 'https://www.example.com/a?b=c') and not requests()
    # the renewal of a certificate behind us
    assert waf_.ask('/.well-known/acme-challenge/token', plain=True)[0] == 200
    assert requests()[0][1] == '/.well-known/acme-challenge/token'
    assert waf_.ask('/.well-known/acme-challenge/../../admin', plain=True)[0] == 308
    assert waf_.ask(host='other.example', plain=True)[0] == 421


def test_server_does_not_answer(start):
    waf_ = start(dict(SITE, backend='https://127.0.0.1:%d' % free()))
    assert waf_.ask()[0] == 502


def test_verified_server(start, pki):
    """ the certificate of the test server comes from an unknown authority """
    assert start(dict(SITE, verify=True)).ask()[0] == 502


def test_many_at_once(start):
    waf_ = start(SITE)
    results = []
    threads = [threading.Thread(target=lambda i=i: results.append((i % 2, waf_.ask(ATTACK if i % 2 else '/ok%d' % i)[0]))) for i in range(60)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    assert sorted(results) == [(0, 200)] * 30 + [(1, 403)] * 30


def test_self_test(start, tmp_path):
    waf_ = start(SITE, dict(SITE, name='Report', hosts=['r.cloud.example.com'], block=False))
    test = SelfTest({'enabled': True, 'policies': [], 'extensions': {}}, str(tmp_path), waf_state=str(tmp_path))
    address = ('127.0.0.1', waf_.ports['https'])
    assert test.web_attack(address)[0] == 'fail'
    (tmp_path / 'rules.json').write_text('{"active": true}')
    assert test.web_attack(address) == ('ok', '2 sites, the test attack was recognised')
    assert waf_.events() == []
    waf_.stop()
    assert test.web_attack(address)[0] == 'fail'


def test_broken_settings(daemon, tmp_path):
    for sites, text in (([dict(SITE, id='1', backend='ftp://x')], 'not the address'), ([dict(SITE, id='1', backend='http://x', exceptions=['942100 a"b'])], 'not an exception'),
                        ([dict(SITE, id='1', backend='http://x', hosts=['a b'])], 'not a host name'), ([], 'no certificate')):
        (tmp_path / 'c.json').write_text(json.dumps({'https': ['127.0.0.1:1'], 'sites': sites}))
        result = subprocess.run([daemon, '-c', str(tmp_path / 'c.json'), '-check'], capture_output=True, text=True)
        assert result.returncode != 0 and text in result.stderr, result.stderr


# ---------------------------------------------------------------- waf.py

def b64(path):
    return base64.b64encode(path.read_bytes()).decode()


def config(pki, hosts='www.example.com,*.cloud.example.com', enabled=1, extra='', backend='https://127.0.0.1:1'):
    return """<opnsense>
<ca><refid>r</refid><descr>Root</descr><crt>%s</crt></ca><ca><refid>m</refid><descr>Mid</descr><caref>r</caref><crt>%s</crt></ca>
<cert><refid>w</refid><descr>Web</descr><caref>m</caref><crt>%s</crt><prv>%s</prv></cert>
<OPNsense><BergfriedWaf><enabled>%d</enabled><interfaces>wan</interfaces><internal>lan</internal><fail_open>1</fail_open><sites>
<site uuid="u-1"><enabled>1</enabled><name>Shop</name><hosts>%s</hosts><backend>%s</backend><certificates>w</certificates><mode>block</mode>
<paranoia>1</paranoia><inspect_kb>512</inspect_kb><verify>0</verify><exceptions>942100 /api/,941100</exceptions></site>
<site uuid="u-2"><enabled>0</enabled><name>Off</name></site>%s</sites></BergfriedWaf></OPNsense></opnsense>""" % (
        b64(pki / 'root.crt'), b64(pki / 'mid.crt'), b64(pki / 'web.crt'), b64(pki / 'web.key'), enabled, hosts, backend, extra)


@pytest.fixture()
def script(monkeypatch, tmp_path, daemon):
    """ waf.py with a rc script that starts the real daemon, and a log of what it calls """
    ports = free(), free()
    monkeypatch.setattr(waf, 'HTTPS_PORT', ports[0])
    monkeypatch.setattr(waf, 'HTTP_PORT', ports[1])
    monkeypatch.setattr(waf, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(waf, 'DAEMON', daemon)
    monkeypatch.setattr(waf, 'CONFIG', str(tmp_path / 'config.xml'))
    monkeypatch.setattr(waf, 'PIDFILE', str(tmp_path / 'pid'))
    calls = tmp_path / 'calls'
    calls.touch()
    pid = tmp_path / 'pid'
    rc = tmp_path / 'rc'
    rc.write_text('#!/bin/sh\necho "$1" >> %s\ncase "$1" in onestart) %s -c %s/state/wafd.json > /dev/null 2>&1 & echo $! > %s;; '
                  'onestop) [ -f %s ] && kill $(cat %s) && rm %s; sleep 0.5;; esac\nexit 0\n' % (calls, daemon, tmp_path, pid, pid, pid, pid))
    ctl = tmp_path / 'ctl'
    ctl.write_text('#!/bin/sh\necho "$@" >> %s\n' % calls)
    for x in (rc, ctl):
        x.chmod(0o755)
    monkeypatch.setattr(waf, 'RC', str(rc))
    monkeypatch.setattr(waf, 'CONFIGCTL', str(ctl))
    monkeypatch.setattr(waf, 'running', lambda: pid.exists())
    # "nobody" may be missing or we are not root
    original = waf.Settings.daemon
    monkeypatch.setattr(waf.Settings, 'daemon', lambda self: dict(original(self), user='', https=['127.0.0.1:%d' % ports[0]], http=['127.0.0.1:%d' % ports[1]]))
    yield calls
    subprocess.run([str(rc), 'onestop'])


def test_apply(script, pki, tmp_path):
    file, state = tmp_path / 'config.xml', tmp_path / 'state'

    def calls():
        text = script.read_text().split('\n')[:-1]
        script.write_text('')
        return text
    file.write_text(config(pki))
    assert waf.apply() == 'OK 1 sites'
    assert calls() == ['onestop', 'onestart', 'filter reload']
    daemon = json.loads((state / 'wafd.json').read_text())
    # the chain without the root
    assert daemon['certificates'][0]['cert'].count('BEGIN CERTIFICATE') == 2
    assert daemon['sites'][0]['http_backend'] == 'http://127.0.0.1' and daemon['sites'][0]['inspect_bytes'] == 524288
    assert oct(state.stat().st_mode)[-3:] == '700' and oct((state / 'wafd.json').stat().st_mode)[-3:] == '600'
    # nothing new, nothing happens
    assert waf.apply() == 'OK 1 sites' and calls() == []
    # what does not load is not used
    file.write_text(config(pki, extra='<site uuid="u-3"><enabled>1</enabled><name>Bad</name><hosts>a b</hosts><backend>http://x</backend>'
                           '<certificates>w</certificates></site>'))
    before = (state / 'wafd.json').read_text()
    assert waf.apply().startswith('ERROR not applied') and calls() == [] and (state / 'wafd.json').read_text() == before
    # the server behind does not run
    file.write_text(config(pki, hosts='www.example.com,shop.example.org'))
    assert waf.apply() == 'OK 1 sites, Shop: no certificate for shop.example.org' and calls() == ['onestop', 'onestart']
    status = waf.status()
    assert status['active'] and len(status['problems']) == 2 and 'does not answer' in status['problems'][1]
    # switched off: first the redirection, no key stays
    file.write_text(config(pki, enabled=0))
    assert waf.apply() == 'OK switched off' and calls() == ['filter reload', 'onestop']
    assert not (state / 'wafd.json').exists() and json.loads((state / 'rules.json').read_text())['active'] is False


def test_hits(monkeypatch, tmp_path):
    monkeypatch.setattr(waf, 'STATE_DIR', str(tmp_path))
    now = time.time()

    def line(path, site='Shop', src='198.51.100.7', when=now, rule=942100):
        return json.dumps({'time': when, 'site': site, 'src': src, 'host': 'x', 'method': 'GET', 'path': path, 'action': 'alert',
                           'rules': [{'id': rule, 'text': 'SQL'}]})
    (tmp_path / 'events.jsonl').write_text('\n'.join([
        line('/api/a'), line('/api/b', src='198.51.100.8'), line('/x', when=now - 8 * 86400), line('/', rule=920350), 'broken', line('/api/x', site='Gone'),
        line('/wp/"x', rule=941100)]))
    rows = {(x['site'], x['rule']): x for x in waf.hits([{'name': 'Shop', 'id': 'u-1', 'exceptions': []}])}
    row = rows['Shop', 942100]
    assert (row['count'], row['entry'], row['uuid'], len(row['sources'])) == (2, '942100 /api/', 'u-1', 2)
    # only the start page or strange characters: the whole site
    assert rows['Shop', 920350]['entry'] == '920350' and rows['Shop', 941100]['entry'] == '941100'
    assert rows['Gone', 942100]['uuid'] is None
    # already an exception
    assert {x['rule']: x['uuid'] for x in waf.hits([{'name': 'Shop', 'id': 'u-1', 'exceptions': ['942100 /api/', '920350']}]) if x['site'] == 'Shop'} == {
        942100: None, 920350: None, 941100: 'u-1'}


def test_event_log(tmp_path):
    (tmp_path / 'e.jsonl').write_text(json.dumps({'time': 5, 'site': 'Shop', 'src': '198.51.100.7', 'host': 'www.example.com', 'method': 'GET',
                                                  'path': '/x', 'action': 'block', 'rules': [{'id': 942100, 'text': 'SQL Injection'}]}) + '\n')
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    collector = Collector(str(tmp_path), {'policies': []}, {}, waf_events=str(tmp_path / 'e.jsonl'))
    event = collector.waf()[0]
    assert (event['layer'], event['action'], event['policy'], event['dst'], event['detail']) == (
        'waf', 'block', 'Shop', 'www.example.com', 'SQL Injection (942100) on GET /x')


def test_pass_unchecked_on_failure(tmp_path):
    calls = []
    health = Health({'enabled': True}, str(tmp_path), lambda *x: calls.append(x), runner=lambda x: '', waf_state=str(tmp_path))
    (tmp_path / 'rules.json').write_text('{"active": true, "fail_open": true}')
    health._waf({'count': 1})
    assert not calls
    health._waf({'count': 2})
    assert calls == [('filter', 'reload')] and (tmp_path / 'bypass').exists()
    health._waf({'count': 3})
    health._waf({'count': 0})
    assert len(calls) == 2 and not (tmp_path / 'bypass').exists()
    (tmp_path / 'rules.json').write_text('{"active": true, "fail_open": false}')
    health._waf({'count': 5})
    assert len(calls) == 2


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or (not os.access('/var/db', os.W_OK) and not os.access('/var/db/bergfried-waf', os.W_OK)),
                    reason='PHP, OPNSENSE_CORE or /var/db/bergfried-waf missing')
def test_rules_of_pf():
    folder = pathlib.Path('/var/db/bergfried-waf')
    folder.mkdir(exist_ok=True)
    target, marker = folder / 'rules.json', folder / 'bypass'
    if target.exists():
        pytest.skip('in use')

    def rules():
        result = subprocess.run(['php', os.path.join(HERE, 'nat_harness.php'), os.environ['OPNSENSE_CORE'],
                                 os.path.join(HERE, '..', 'src/etc/inc/plugins.inc.d/bergfried_waf.inc')], capture_output=True, text=True)
        assert not result.stderr, result.stderr
        return result.stdout.splitlines()
    data = {'active': True, 'interfaces': ['wan'], 'internal': ['lan'], 'https_port': 18443, 'http_port': 18080, 'fail_open': True}
    try:
        target.write_text(json.dumps(data))
        lines = rules()
        redirects, passes = [x for x in lines if x.startswith('250 rdr')], [x for x in lines if x.startswith('500000 pass')]
        assert len(redirects) == 8 and len(passes) == 8 and len(lines) == 16, lines
        assert redirects[0].startswith('250 rdr on vtnet0 inet proto tcp from {any} to {(vtnet0)} port {443} -> 127.0.0.1 port 18443'), redirects[0]
        assert any(x.startswith('250 rdr on vtnet1 inet6 proto tcp from {any} to {(vtnet0)} port {80} -> ::1 port 18080') for x in redirects), redirects
        assert 'in' in passes[0].split() and 'quick' in passes[0] and '{127.0.0.1} port {18443}' in passes[0], passes[0]
        # a lost first answer must not cost the visitor a minute
        assert all('sloppy' in x for x in passes), passes[0]
        marker.touch()
        assert rules() == []
        marker.unlink()
        target.write_text(json.dumps(dict(data, active=False)))
        assert rules() == []
    finally:
        target.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)
