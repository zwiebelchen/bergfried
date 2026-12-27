"""
Tests for os-bergfried-htmlfilter. With BERGFRIED_ICAPD (path of the built
bergfried-icapd), squid, openssl and curl a real Squid decrypts a page and
sends it through the filter, alone and behind a second ICAP service.
"""
import fcntl
import gzip
import http.server
import json
import os
import pathlib
import re
import resource
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

import jinja2
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'src', 'opnsense')
CORE = os.path.join(HERE, '..', '..', 'bergfried')
sys.path.insert(0, os.path.join(CORE, 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(CORE, 'tests'))
sys.path.insert(0, os.path.join(SRC, 'scripts', 'bergfried'))

import lib.backends  # noqa: E402
lib.backends.__path__.append(os.path.join(SRC, 'scripts', 'bergfried', 'lib', 'backends'))
from lib import compiler  # noqa: E402
from lib.backends import inspection  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.events import Collector  # noqa: E402
from test_compiler import render as render_policy, traverse  # noqa: E402
import htmlfilter  # noqa: E402

ICAPD = os.environ.get('BERGFRIED_ICAPD', '')
CONFIG = """
<opnsense><OPNsense>
  <proxy><forward><icap><enable>0</enable><ResponseURL>icap://[::1]:1344/avscan</ResponseURL></icap></forward></proxy>
  <BergfriedTls><enabled>1</enabled><fail_closed>proxy,malware</fail_closed></BergfriedTls>
  <BergfriedHtmlFilter>
    <enabled>1</enabled><ads>1</ads><ads_lists>easylist,ublock</ads_lists><cookies>1</cookies><youtube>1</youtube>
    <exempt>*.shop.example,Bank.example.</exempt>
    <rules>||own.example^
example.com##.own</rules>
  </BergfriedHtmlFilter>
</OPNsense></opnsense>
"""


def render(xml, template):
    data = traverse(ET.fromstring(xml))
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(SRC, 'service', 'templates')),
                             trim_blocks=True, extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    return env.get_template('OPNsense/BergfriedHtmlFilter/%s' % template).render(data)


RULES = ''.join('||ads%d.example^\n' % x for x in range(30))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(htmlfilter, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(htmlfilter, 'CATALOG', os.path.join(SRC, 'data', 'bergfried', 'htmlfilter', 'lists.json'))
    monkeypatch.setattr(htmlfilter, 'SOURCES_ACL', str(tmp_path / 'src.acl'))
    monkeypatch.setattr(htmlfilter, 'INSPECTION', str(tmp_path / 'inspection'))
    monkeypatch.setattr(htmlfilter, 'TLS_STATUS', str(tmp_path / 'tls_status.json'))
    fetched = []

    def fetch(url, last_modified=None):
        fetched.append((url, last_modified))
        if url.endswith('/filters.txt'):
            return RULES + '!#include part.txt\n!#include ../../evil.txt\n', 'Mon'
        if last_modified:
            return None, last_modified
        return ('||part.example^\n' if url.endswith('part.txt') else RULES), 'Mon'
    monkeypatch.setattr(htmlfilter, 'fetch', fetch)

    def settings(xml=CONFIG):
        filename = tmp_path / 'htmlfilter.json'
        filename.write_text(render(xml, 'htmlfilter.json'))
        return htmlfilter.load_settings(str(filename))
    return settings, fetched, tmp_path


def test_apply(env):
    settings, fetched, tmp_path = env
    assert htmlfilter.apply(settings())
    config = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
    assert [os.path.basename(x['path']) for x in config['lists']] == \
        ['easylist.txt', 'ublock.txt', 'cookies.txt', 'ublock-cookies.txt']
    assert all(x['hide'] and x['block'] and not x['answer'] for x in config['lists'])
    assert config['exempt'] == ['shop.example', 'bank.example'] and config['youtube']
    assert config['rules'] == ['||own.example^', 'example.com##.own']
    assert re.match('^[a-f0-9]{12}$', config['token'])
    assert (tmp_path / 'src.acl').read_text() == '0.0.0.0/32\n'
    text = (tmp_path / 'state' / 'lists' / 'ublock.txt').read_text()
    assert '||part.example^' in text
    assert not any('evil' in x[0] for x in fetched)
    # nothing is due, nothing changes, the token stays
    count = len(fetched)
    assert not htmlfilter.apply(settings()) and len(fetched) == count


def test_readable_for_the_service(env):
    """ bergfried-icapd runs as nobody, configd starts the script with umask 027 """
    settings, fetched, tmp_path = env
    old = os.umask(0o027)
    try:
        htmlfilter.apply(settings())
    finally:
        os.umask(old)
    # an earlier version left them closed, and no list is due
    for name in ('', 'lists', 'stats'):
        os.chmod(tmp_path / 'state' / name, 0o750)
    fetched.clear()
    htmlfilter.apply(settings())
    assert not fetched
    for base, dirs, files in os.walk(tmp_path / 'state'):
        if os.path.basename(base) == 'raw':
            continue    # copies of the downloads, only for the script itself
        assert os.stat(base).st_mode & 0o005 == 0o005, base
        for name in files:
            assert os.stat(os.path.join(base, name)).st_mode & 0o004, name


def test_refresh(env):
    settings, fetched, tmp_path = env
    htmlfilter.apply(settings())
    lists = htmlfilter.Lists()
    before = os.stat(lists.path('easylist')).st_mtime_ns
    lists.meta['easylist']['last_success'] -= 25 * 3600
    fetched.clear()
    assert not lists.refresh('easylist')
    assert fetched == [('https://easylist.to/easylist/easylist.txt', 'Mon')]
    assert os.stat(lists.path('easylist')).st_mtime_ns == before


def test_answers(env):
    settings, fetched, tmp_path = env
    xml = CONFIG.replace('<cookies>1</cookies>', '<cookies>0</cookies><answers>1</answers><answer_clients>10.10.12.2</answer_clients>'
                         '<clients>10.10.12.0/24,192.168.1.5</clients><clients_exempt>10.10.12.7</clients_exempt>'
                         '<own_lists>https://lists.example/a.txt</own_lists>')
    htmlfilter.apply(settings(xml))
    config = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
    assert config['answer_clients'] == ['10.10.12.2'] and config['clients'] == ['10.10.12.0/24', '192.168.1.5']
    assert config['clients_exempt'] == ['10.10.12.7'] and config['followed'] == []
    # users, groups and devices: their addresses come from the compiler
    htmlfilter.apply(settings(xml.replace('>10.10.12.2<', '>user:lars<').replace('>10.10.12.7<', '>10.10.12.7,device:tv<')))
    config = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
    assert not config['age']
    # the age: only with the confirmation, only for single devices
    for ack, who, expected in (('1', '10.10.12.2,user:lars,10.0.0.0/8', (True, ['10.10.12.2'])), ('0', '10.10.12.2', (False, ['10.10.12.2'])), ('1', '', (False, []))):
        htmlfilter.apply(settings(xml.replace('<answers>', '<age_answers>1</age_answers><age_ack>%s</age_ack><age_clients>%s</age_clients><answers>' % (ack, who))))
        age = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
        assert (age['age'], age['age_clients'], age['age_limit']) == expected + (18,)
    assert (config['answer_clients'], config['clients_exempt'], config['followed']) == ([], ['10.10.12.7'], ['answer_clients'])
    assert [(os.path.basename(x['path']), x['hide']) for x in config['lists'] if x['answer']] == [('ublock-cookies.txt', False)]


def test_more_lists(env):
    settings, fetched, tmp_path = env
    xml = CONFIG.replace('<cookies>1</cookies>', '<cookies>1</cookies><annoyances>adguard-popups</annoyances>'
                         '<own_lists>https://lists.example/a.txt\nhttp://plain.example/b.txt\n"bad"</own_lists>') \
        .replace('easylist,ublock<', 'easylist,adguard-mobile<')
    htmlfilter.apply(settings(xml))
    names = [os.path.basename(x['path']) for x in json.loads((tmp_path / 'state' / 'icapd.json').read_text())['lists']]
    own = htmlfilter.own_key('https://lists.example/a.txt') + '.txt'
    assert set(names) == {'easylist.txt', 'adguard-mobile.txt', 'cookies.txt', 'ublock-cookies.txt', 'adguard-popups.txt', own, 'ublock.txt'}
    assert not any('plain' in x[0] or 'bad' in x[0] for x in fetched)
    assert 'lists.example/a.txt' in [x['name'] for x in htmlfilter.status(settings(xml), is_running=True)['lists']]


def test_model_and_catalog_agree():
    model = ET.parse(os.path.join(SRC, 'mvc', 'app', 'models', 'OPNsense', 'BergfriedHtmlFilter', 'HtmlFilter.xml')).getroot()
    options = [x.tag for name in ('ads_lists', 'annoyances') for x in model.find('items/%s/OptionValues' % name)]
    catalog = json.load(open(os.path.join(SRC, 'data', 'bergfried', 'htmlfilter', 'lists.json')))
    assert set(options) == set(catalog) - {'cookies', 'ublock-cookies'} and len(options) == len(set(options))
    assert all(x['license'].startswith('GPL-3.0') and all(u.startswith('https://') for u in x['urls']) for x in catalog.values())


def test_failed_download_keeps_list(env, monkeypatch):
    settings, fetched, tmp_path = env
    htmlfilter.apply(settings())
    lists = htmlfilter.Lists()
    lists.meta['cookies']['last_success'] -= 25 * 3600
    monkeypatch.setattr(htmlfilter, 'fetch', lambda url, modified=None: ('<html>blocked</html>', None))
    assert not lists.refresh('cookies')
    assert lists.available('cookies') and '||ads1.example^' in open(lists.path('cookies')).read()
    assert not lists.due('cookies')     # next attempt after an hour
    result = htmlfilter.status(settings(), htmlfilter.Lists(), is_running=True)
    assert [x['error'] for x in result['lists']].count('not a filter list') == 1


def test_youtube_only(env):
    settings, fetched, tmp_path = env
    xml = CONFIG.replace('<ads>1</ads>', '<ads>0</ads>').replace('<cookies>1</cookies>', '<cookies>0</cookies>')
    htmlfilter.apply(settings(xml))
    config = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
    assert [(os.path.basename(x['path']), x['hide'], x['block']) for x in config['lists']] == [('ublock.txt', False, False)]


def test_status_without_rules(env):
    settings, fetched, tmp_path = env
    htmlfilter.apply(settings())
    (tmp_path / 'tls_status.json').write_text('{"active": true}')
    for count, active in ((0, False), (7, True)):
        (tmp_path / 'state' / 'stats' / 'stats.json').write_text(json.dumps({'hide_rules': count, 'block_rules': 0}))
        assert htmlfilter.status(settings(), is_running=True)['active'] == active


def test_status(env):
    settings, fetched, tmp_path = env
    result = htmlfilter.status(settings(), is_running=False)
    assert not result['active'] and len(result['problems']) == 2 and len(result['notes']) == 4
    htmlfilter.apply(settings())
    (tmp_path / 'tls_status.json').write_text('{"active": true}')
    result = htmlfilter.status(settings(), is_running=True)
    assert result['active'] and result['notes'] == [] and all(x['rules'] for x in result['lists'])


def test_templates():
    assert 'enable="YES"' in render(CONFIG, 'rc.conf.d')
    off = CONFIG.replace('<BergfriedHtmlFilter>\n    <enabled>1', '<BergfriedHtmlFilter>\n    <enabled>0')
    assert 'enable="NO"' in render(off, 'rc.conf.d')
    assert 'icap' not in render(off, 'squid.conf')
    assert 'icap' not in render(CONFIG.replace('<BergfriedTls><enabled>1', '<BergfriedTls><enabled>0'), 'squid.conf')
    # ICAP of the web proxy is switched off: its service does not exist
    assert 'response_mod' not in render(CONFIG, 'squid.conf')
    chained = render(CONFIG.replace('<enable>0</enable>', '<enable>1</enable>'), 'squid.conf')
    assert 'adaptation_service_chain bergfried_html_res_chain response_mod bergfried_html_res' in chained
    assert 'request_mod' not in chained
    assert 'youtube' not in render(CONFIG.replace('<youtube>1', '<youtube>0'), 'squid.conf')
    json.loads(render(CONFIG, 'htmlfilter.json'))


# ---- with a real Squid ----------------------------------------------------

BRANDS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'data', 'bergfried', 'htmlfilter', 'brands.json')
PAGE = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>News</title><script>var a</script></head>' \
       '<body><div class="cookie-banner">Grüße</div>%s</body></html>' % ('<p>text</p>' * 20000)


# path: content, encoding, size of the chunks (None: length known), pause between them
SPECIAL = {
    '/page': (b'x' * 20000, None, None, 0),
    '/setup.exe': (b'MZ' + b'program' * 30000, None, 3000, 0),
    '/large': (b'x' * 20_000_000, None, None, 0),
    '/slow-large': (b'x' * 600000, None, 20000, 0.2),
    '/evil/gzip': (gzip.compress(b'a' * 30000 + b'EVIL-PAYLOAD' + b'b' * 3000), 'gzip', None, 0),
    '/evil/gzip-chunked': (gzip.compress(os.urandom(60000) + b'EVIL-PAYLOAD'), 'gzip', 500, 0),
    '/evil/scattered': (b'c' * 2000 + b'EVIL-PAYLOAD' + b'd' * 2000, None, 7, 0),
    '/evil/late': (b'c' * 900000 + b'EVIL-PAYLOAD' + b'd' * 90000, None, None, 0),
}


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    # header and page are two packets, waiting for each other for 40 ms would be the test and not the filter
    disable_nagle_algorithm = True
    seen = []

    def log_message(self, *args):
        pass

    def special(self, content, encoding, chunk, pause):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        if encoding:
            self.send_header('Content-Encoding', encoding)
        self.send_header(*(('Transfer-Encoding', 'chunked') if chunk else ('Content-Length', str(len(content)))))
        self.end_headers()
        try:
            for start in range(0, len(content), chunk) if chunk else ():
                part = content[start:start + chunk]
                self.wfile.write(b'%x\r\n%s\r\n' % (len(part), part))
                self.wfile.flush()
                time.sleep(pause)
            self.wfile.write(b'0\r\n\r\n' if chunk else content)
        except OSError:
            pass

    def do_GET(self):
        Origin.seen.append((self.headers.get('Host'), self.path, self.headers.get('Accept-Encoding')))
        kind, body, extra = 'text/html; charset=utf-8', PAGE.encode(), {}
        if self.path in SPECIAL:
            return self.special(*SPECIAL[self.path])
        if self.path == '/malware':
            # what Suricata recognises comes first, the rest takes a while
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            try:
                for piece in [b'EVIL-PAYLOAD' + b'.' * 3000] + [b'.' * 3000] * 30 + [b'END']:
                    self.wfile.write(b'%x\r\n%s\r\n' % (len(piece), piece))
                    self.wfile.flush()
                    time.sleep(0.1)
                self.wfile.write(b'0\r\n\r\n')
            except OSError:
                pass
            return
        if self.path == '/slow':
            # a page that never ends: its start has to arrive at once
            self.send_response(200)
            self.send_header('Content-Type', kind)
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for piece in (b'<!doctype html><html><head><title>x</title></head><body>first', b'second'):
                self.wfile.write(b'%x\r\n%s\r\n' % (len(piece), piece))
                self.wfile.flush()
                time.sleep(6)
            self.wfile.write(b'0\r\n\r\n')
            return
        if self.path.startswith('/fake'):
            extra['Content-Security-Policy'] = "script-src 'none'"
            field = {'/fake/late': b'<div id=root></div>'}.get(self.path, b'<form><input type=password></form>')
            # what gives it away comes last, on a page that is already on its way
            body = b'<!DOCTYPE html><html><head><title>%s</title></head><body>%s%s</body></html>' % (b'Club' if 'end' in self.path else b'Netflix - Login', b' ' * 300000, field)
            if 'end' in self.path:
                body = body.replace(b'</body>', b'<img src="https://assets.nflxext.com/a.png"><script src="https://api.telegram.org/bot1:2/send"></script></body>')
        elif self.path == '/fragment':
            body = b'<div class="cookie-banner">part</div>'
        elif self.path == '/csp':
            extra['Content-Security-Policy'] = "default-src 'none'; img-src 'self'"
        elif self.path == '/file.bin':
            kind, body = 'application/octet-stream', os.urandom(3000000)
        elif self.path == '/broken':
            extra['Content-Encoding'] = 'gzip'
        elif self.path == '/cached':
            extra['Cache-Control'] = 'public, max-age=600'
        elif self.path.startswith('/youtubei/v1/player'):
            kind, body = 'application/json; charset=UTF-8', b'{"adPlacements":[1],"videoDetails":{"title":"adPlacements"}}'
            if 'video=' in self.path:
                body = json.dumps({'streamingData': {'url': 'secret'}, 'videoDetails': {'videoId': 'x', 'channelId': 'UC' + self.path[-1] * 22, 'author': 'Someone'}}).encode()
        elif self.path.startswith('/watch'):
            body = b'<!DOCTYPE html><html><head><title>x</title></head><body><script>var ytInitialPlayerResponse = {"streamingData":{},"videoDetails":{"videoId":"x","channelId":"UC%s"}};</script></body></html>' % (self.path[-1].encode() * 22)
        if 'gzip' in (self.headers.get('Accept-Encoding') or '') and self.path != '/broken' and kind != 'application/octet-stream':
            body = gzip.compress(body)
            extra['Content-Encoding'] = 'gzip'
        self.send_response(200)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        if self.path.startswith('/youtubei'):
            return self.do_GET()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        body = data if self.path == '/echo' else b'%d' % len(data)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class OtherService(threading.Thread):
    """ stands for c-icap: counts responses, changes nothing """
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.create_server(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.scanned = []
        self.open = []

    def stop(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        for conn in self.open:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def run(self):
        while True:
            try:
                conn = self.sock.accept()[0]
            except OSError:
                return
            self.open.append(conn)
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn, conn.makefile('rb') as handle:
            while True:
                head = b''
                while not head.endswith(b'\r\n\r\n'):
                    line = handle.readline()
                    if not line:
                        return
                    head += line
                if head.startswith(b'OPTIONS'):
                    conn.sendall(b'ICAP/1.0 200 OK\r\nMethods: RESPMOD\r\nISTag: "x"\r\nAllow: 204\r\nPreview: 0\r\n'
                                 b'Transfer-Preview: *\r\nEncapsulated: null-body=0\r\n\r\n')
                    continue
                size = int(re.search(rb'(?:res|null)-body=(\d+)', head).group(1))
                self.scanned.append(handle.read(size).split(b' ')[1])
                if b'null-body' not in head:
                    while handle.readline().strip() not in (b'0', b'0; ieof'):
                        pass
                    handle.readline()
                conn.sendall(b'ICAP/1.0 204 No Content\r\nISTag: "x"\r\nEncapsulated: null-body=0\r\n\r\n')


def _free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _certgen():
    for path in ('/usr/lib/squid/security_file_certgen', '/usr/local/libexec/squid/security_file_certgen'):
        if os.path.isfile(path):
            return path
    return None


def _network(name):
    """ wait for the tap interface of bergfried-icapd and switch it on """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _ in range(50):
            try:
                fcntl.ioctl(sock, 0x8914, struct.pack('16sH22x', name.encode(), 1))     # SIOCSIFFLAGS, IFF_UP
                return
            except OSError:
                time.sleep(0.1)
    raise AssertionError('no interface %s' % name)


IPS_RULES = '''
drop http [127.0.0.0/8] any -> $EXTERNAL_NET any (msg:"Test beacon"; flow:established,to_server; http.uri; content:"/gate.php"; classtype:trojan-activity; sid:1000000101; rev:1;)
drop http $EXTERNAL_NET any -> [127.0.0.0/8] any (msg:"Test download"; flow:established,from_server; file_data; content:"EVIL-PAYLOAD"; sid:1000000102; rev:1;)
alert http [127.0.0.0/8] any -> $EXTERNAL_NET any (msg:"Test post"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"secret=1"; sid:1000000103; rev:1;)
drop http [192.0.2.0/24] any -> $EXTERNAL_NET any (msg:"Other network"; http.uri; content:"/"; sid:1000000104; rev:1;)
drop tls [127.0.0.0/8] any -> any any (msg:"Not HTTP"; tls.sni; content:"x"; sid:1000000105; rev:1;)
'''


DLP = {'limit': 4 << 20, 'rules': [
    {'name': 'Customers', 'block': True, 'kinds': ['iban', 'card'], 'count': 3}, {'name': 'Project', 'words': ['Projekt Titan']}]}


@pytest.fixture(params=['alone', 'chained', 'inspected'])
def proxy(request):
    # strict: nothing passes without the filter and the intrusion prevention
    strict = request.param == 'strict'
    # waiting: the content goes through Suricata, both together
    waiting = request.param == 'waiting'
    strict = strict or waiting
    inspected = request.param == 'inspected' or strict
    if inspected and (os.geteuid() != 0 or not shutil.which('suricata') or not os.path.exists('/dev/net/tun')):
        pytest.skip('needs root, Suricata and tap interfaces')
    if not ICAPD or not all(shutil.which(x) for x in ('squid', 'openssl', 'curl')) or not _certgen():
        pytest.skip('bergfried-icapd (BERGFRIED_ICAPD), squid with SSL bump, openssl or curl missing')
    d = pathlib.Path(tempfile.mkdtemp(prefix='bergfried-html-'))
    names = ['news.example', 'www.shop.example', 'ads.example', 'www.youtube.com', 'konto.pages.dev', 'neu.pages.dev', 'club.example', 'www.netflix.com']

    def cert(name, *extra):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(d / (name + '.key')),
                        '-out', str(d / (name + '.crt')), '-days', '2', '-subj', '/CN=' + name] + list(extra),
                       check=True, capture_output=True)
    cert('ca', '-addext', 'basicConstraints=critical,CA:TRUE')
    cert('srv', '-addext', 'subjectAltName=' + ','.join('DNS:' + x for x in names))
    (d / 'ca.pem').write_text((d / 'ca.key').read_text() + (d / 'ca.crt').read_text())
    (d / 'hosts').write_text('127.0.0.1 %s\n' % ' '.join(names))
    (d / 'files').mkdir()
    (d / 'src.acl').write_text('127.0.0.0/8\n')
    (d / 'list.txt').write_text('news.example##+js(trusted-click-element, button#yes, , 1000)\n##.cookie-banner\n||ads.example^$third-party\n!#if cap_html_filtering\n'
                                '||www.youtube.com/youtubei/v1/player?$xhr,1p,replace=/"adPlacements"/"no_ads"/\n!#endif\n')
    port, icap_port, origin_port = _free_port(), _free_port(), _free_port()
    (d / 'icapd.json').write_text(json.dumps({
        'listen': '127.0.0.1:%d' % icap_port, 'token': 'test', 'youtube': True, 'channels_mode': 'allow', 'channels': ['https://www.youtube.com/channel/UC' + 'a' * 22], 'channel_clients': ['127.0.0.0/8'] if request.param == 'chained' else ['192.0.2.1'], 'exempt': ['shop.example'],
        'phishing': {'mode': 'warn' if request.param == 'alone' else 'report', 'catalog': BRANDS, 'own': []},
        'answer_clients': ['127.0.0.0/8'] if request.param == 'chained' else ['192.0.2.1'],
        'age': True, 'age_limit': 16, 'age_clients': ['127.0.0.1'] if request.param == 'alone' else ['192.0.2.1'],
        'lists': [{'path': str(d / 'list.txt'), 'hide': True, 'block': True, 'answer': True}], 'stats': str(d / 'stats.json'),
        'dlp': str(d / 'dlp.json'), 'cloud': str(d / 'cloud.json'), 'files': {'folder': str(d / 'files'), 'kinds': ['program'], 'limit': 5 << 20, 'wait': ['program'] if request.param == 'held' else [], 'patience': 600, 'results': str(d / 'results.json')}, 'dlp_users': str(d / 'dlp_users.json'), 'url_rules': str(d / 'url_rules.json'), 'url_events': str(d / 'url_events.jsonl'),
        'mirror': {'device': 'tap:bftest0', 'socket': str(d / 'alerts.sock'), 'events': str(d / 'ips_events.jsonl'),
                   'output': 'tap:bftest1' if waiting else ''}
        if inspected else {}, 'ips_required': strict}))
    (d / 'dlp.json').write_text(json.dumps(dict(DLP, events=str(d / 'dlp_events.jsonl'), required=strict)))
    other = OtherService()
    other.start()
    config = CONFIG if request.param == 'alone' else CONFIG.replace('<enable>0</enable>', '<enable>1</enable>')
    if inspected:
        config = config.replace('<youtube>1<', '<ips>1</ips><youtube>1<')
    config = config.replace('</OPNsense>', '<BergfriedDlp><enabled>1</enabled></BergfriedDlp><BergfriedSandbox><enabled>1</enabled>%s</BergfriedSandbox></OPNsense>' % ('<wait>program</wait>' if request.param == 'held' else ''))
    if strict:
        config = config.replace('<fail_closed>proxy,malware</fail_closed>', '<fail_closed>proxy,attacks,urls,data</fail_closed>')
    include = render(config, 'squid.conf').replace('127.0.0.1:1345', '127.0.0.1:%d' % icap_port) \
        .replace('/usr/local/etc/squid/bergfried_src.acl', str(d / 'src.acl'))
    icap = 'icap_enable off' if request.param == 'alone' else \
        'icap_enable on\nicap_service response_mod respmod_precache icap://127.0.0.1:%d/avscan' % other.port
    after = '' if request.param == 'alone' else 'adaptation_access response_mod allow all'
    (d / 'squid.conf').write_text(f"""
http_port 127.0.0.1:{port} ssl-bump cert={d}/ca.pem generate-host-certificates=on dynamic_cert_mem_cache_size=4MB
sslcrtd_program {_certgen()} -s {d}/ssl_db -M 4MB
sslcrtd_children 1 startup=1
ssl_bump bump all
sslproxy_cert_error allow all
tls_outgoing_options flags=DONT_VERIFY_PEER
{icap}
{include}
{after}
http_access allow localhost
http_access deny all
hosts_file {d}/hosts
pid_filename {d}/squid.pid
cache_log {d}/cache.log
access_log none
cache_mem 16 MB
pinger_enable off
shutdown_lifetime 1 seconds
coredump_dir {d}
""")
    subprocess.run([_certgen(), '-c', '-s', str(d / 'ssl_db'), '-M', '4MB'], check=True, capture_output=True)
    for root, dirs, files in os.walk(d):
        for name in dirs + files:
            os.chmod(os.path.join(root, name), 0o777)
    os.chmod(d, 0o777)
    parse = subprocess.run(['squid', '-k', 'parse', '-f', str(d / 'squid.conf')], capture_output=True, text=True)
    assert parse.returncode == 0 and 'ERROR' not in parse.stderr, parse.stderr
    server = http.server.ThreadingHTTPServer(('127.0.0.1', origin_port), Origin)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(d / 'srv.crt', d / 'srv.key')
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Origin.seen.clear()
    icapd = subprocess.Popen([ICAPD, '-c', str(d / 'icapd.json')], stdout=subprocess.DEVNULL)
    suricata = None
    if inspected:
        _network('bftest0')
        if waiting:
            _network('bftest1')
        base = d / 'inspection'
        base.mkdir()
        rules, blocking = inspection.convert(IPS_RULES.strip().split('\n'), waiting)
        assert len(rules) == 4 and blocking == 3
        (base / 'inspection.rules').write_text('\n'.join([inspection.TEST_RULE] + rules) + '\n')
        (base / 'suricata.yaml').write_text(inspection.Backend(str(base)).config(
            'bftest0', str(d / 'alerts.sock'), str(d / 'command.sock'), '/etc/suricata',
            'bftest1' if waiting else '', 'af-packet'))
        check = subprocess.run(['suricata', '-T', '-c', str(base / 'suricata.yaml'), '-l', str(base)], capture_output=True, text=True)
        assert check.returncode == 0, check.stdout + check.stderr
        def start():
            return subprocess.Popen(['suricata', '-c', str(base / 'suricata.yaml'), '--af-packet' if waiting else '--pcap=bftest0', '-l', str(base)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        suricata = start()
        for _ in range(100):
            if (d / 'command.sock').exists():
                break
            time.sleep(0.2)
        time.sleep(1)
    squid = subprocess.Popen(['squid', '-N', '-f', str(d / 'squid.conf')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    class Proxy:
        folder, scanned, mode = d, other.scanned, request.param

        @staticmethod
        def get(host, path, dest='document', *args, timeout='10', encoding='gzip, deflate, br, zstd'):
            out = d / 'out'
            out.unlink(missing_ok=True)
            result = subprocess.run(
                ['curl', '-s', '-k', '--max-time', timeout, '-x', 'http://127.0.0.1:%d' % port, '-D', '-', '-o', str(out),
                 '-H', 'Sec-Fetch-Dest: ' + dest, '-H', 'Accept-Encoding: ' + encoding] + list(args) +
                ['https://%s:%d%s' % (host, origin_port, path)], capture_output=True).stdout.decode('latin-1')
            body = out.read_bytes() if out.exists() else b''
            headers = result.split('\r\n\r\n')[-2] if '\r\n\r\n' in result else ''
            if 'content-encoding: gzip' in headers.lower() and path not in ('/broken', '/slow'):
                body = gzip.decompress(body)
            return headers, body

        @staticmethod
        def stop_filter():
            icapd.kill()
            icapd.wait()

        stop_scan = other.stop

        @staticmethod
        def stop_suricata():
            suricata.kill()
            suricata.wait()

        @staticmethod
        def start_suricata():
            nonlocal suricata
            (d / 'command.sock').unlink(missing_ok=True)
            suricata = start()

        @staticmethod
        def fetch(path, seconds=30):
            """ for several at once: (code, body, exit code of curl) """
            result = subprocess.run(['curl', '-s', '-k', '--compressed', '--max-time', str(seconds), '-x', 'http://127.0.0.1:%d' % port,
                                     '-w', '\n%{http_code}', 'https://news.example:%d%s' % (origin_port, path)], capture_output=True)
            body, _, code = result.stdout.rpartition(b'\n')
            return int(code), body, result.returncode
    try:
        for _ in range(160 if strict else 40):
            if Proxy.get('news.example', '/fragment')[0].startswith('HTTP/1.1 200'):
                break
            time.sleep(0.25)
        yield Proxy
    finally:
        for process in [squid, icapd] + ([suricata] if suricata else []):
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
        server.shutdown()
        server.server_close()
        try:
            other.stop()
        except OSError:
            pass
        shutil.rmtree(d, ignore_errors=True)


def test_pages(proxy):
    headers, body = proxy.get('news.example', '/')
    page = body.decode()
    page = re.sub(r'<script src="https://news.example:\d+/\.bergfried-test/[\w-]+\.js"></script>', '', page)
    link = re.search(r'<title>News</title><link rel="stylesheet" href="(https://news.example:\d+(/\.bergfried-test/\w+\.css))"><script>', page)
    assert link, page[:300] + headers
    assert page.replace(link.group(0), '<title>News</title><script>') == PAGE
    # the origin was only asked for encodings the filter knows
    assert [x[2] for x in Origin.seen if x[1] == '/'] == ['gzip' if proxy.mode == 'inspected' else 'gzip, br']
    headers, css = proxy.get('news.example', link.group(2), 'style')
    assert ' 200' in headers.split('\r\n')[0] and 'text/css' in headers
    assert b'.cookie-banner{display: none !important}' in css
    assert not any('bergfried' in x[1] for x in Origin.seen)
    # client without compression, content security policy
    headers, body = proxy.get('news.example', '/csp', encoding='identity')
    assert b'/.bergfried-test/' in body and "default-src 'none'; img-src 'self'; style-src-elem https://news.example:" in headers
    if proxy.mode != 'alone':
        # the page was scanned before it was changed, other types are scanned too
        assert any(x.endswith(b'/') for x in proxy.scanned)
        proxy.get('news.example', '/file.bin', 'empty')
        assert any(x.endswith(b'/file.bin') for x in proxy.scanned)


def test_unchanged(proxy):
    for host, path, dest in (('news.example', '/fragment', 'document'), ('news.example', '/', 'empty'),
                             ('www.shop.example', '/', 'document')):
        assert b'bergfried' not in proxy.get(host, path, dest)[1], (host, path, dest)
    headers, body = proxy.get('news.example', '/file.bin', 'empty')
    assert len(body) == 3000000
    # wrongly declared encoding: exactly what the server sent
    assert proxy.get('news.example', '/broken')[1] == PAGE.encode()
    # uploads arrive completely
    (proxy.folder / 'upload').write_bytes(b'x' * 2000000)
    assert proxy.get('news.example', '/upload', 'empty', '--data-binary', '@%s' % (proxy.folder / 'upload'))[1] == b'2000000'


def test_start_of_page_is_not_delayed(proxy):
    body = proxy.get('news.example', '/slow', timeout='5', encoding='identity')[1]
    assert b'/.bergfried-test/' in body and body.endswith(b'first')


def test_blocking(proxy):
    page = ('-H', 'Referer: https://news.example/')
    assert ' 403' in proxy.get('ads.example', '/ad.js', 'script', *page)[0].split('\r\n')[0]
    assert ' 200' in proxy.get('ads.example', '/ad.js', 'script', '-H', 'Referer: https://ads.example/')[0].split('\r\n')[0]
    assert ' 200' in proxy.get('ads.example', '/', 'document', *page)[0].split('\r\n')[0]
    assert ' 200' in proxy.get('ads.example', '/ad.js', 'script', '-H', 'Referer: https://www.shop.example/')[0].split('\r\n')[0]


def test_youtube(proxy):
    body = proxy.get('www.youtube.com', '/youtubei/v1/player?prettyPrint=false', 'empty', '-d', '{"videoId":"x"}')[1]
    assert 'no_ads' in json.loads(body) and 'adPlacements' not in json.loads(body)


def test_youtube_channels(proxy):
    chosen = proxy.mode == 'chained'
    for channel, good in (('a', True), ('b', not chosen)):
        data = json.loads(proxy.get('www.youtube.com', '/youtubei/v1/player?video=%s' % channel, 'empty', '-d', '{}')[1])
        assert ('streamingData' in data) == good and (good or data['playabilityStatus']['status'] == 'ERROR')
        headers, body = proxy.get('www.youtube.com', '/watch?v=%s' % channel)
        assert (' 200' if good else ' 403') in headers.split('\r\n')[0] and (b'ytInitial' in body) == good
    if chosen:
        assert 'YouTube: Someone (UC' + 'b' * 22 in (proxy.folder / 'url_events.jsonl').read_text()


def test_cache(proxy):
    # a changed page is not stored
    for _ in range(2):
        assert b'/.bergfried-test/' in proxy.get('news.example', '/cached')[1]
    assert [x[1] for x in Origin.seen].count('/cached') == 2


def test_cookie_answers(proxy):
    """ the script only where a rule exists and only for the chosen clients """
    if proxy.mode == 'alone':
        # chosen for the question about the age: on every page, and not the answers about cookies
        headers, body = proxy.get('news.example', '/csp')
        found = re.search(rb'<script src="https://news.example:\d+(/\.bergfried-test/\w+-age\.js)"></script>', body)
        assert found and 'script-src-elem https://news.example' in headers and b'-age.js' in proxy.get('ads.example', '/')[1]
        script = proxy.get('news.example', found.group(1).decode(), 'script')[1]
        assert b'bergfried-age' in script and script.endswith(b'})(16);\n') and b'button#yes' not in script
        return
    if proxy.mode != 'chained':
        # nobody gets the script by asking for it
        assert b'bergfried-age' not in proxy.get('news.example', '/.bergfried-test/x-age.js', 'script')[1]
    headers, body = proxy.get('news.example', '/csp')
    found = re.search(rb'<script src="https://news.example:\d+(/\.bergfried-test/\w+\.js)"></script>', body)
    assert bool(found) == (proxy.mode == 'chained')
    assert ('script-src-elem https://news.example' in headers) == (proxy.mode == 'chained')
    if found:
        headers, script = proxy.get('news.example', found.group(1).decode(), 'script')
        assert 'text/javascript' in headers and b'[["button#yes"],[],1000]' in script
    assert b'.js"></script>' not in proxy.get('ads.example', '/')[1]


@pytest.mark.parametrize('proxy', ['chained', 'strict', 'waiting'], indirect=True)
def test_failures(proxy):
    """ page TLS inspection, "Block traffic when these fail" """
    def load():
        headers, body = proxy.get('news.example', '/', 'document', '-H', 'Accept-Language: de')
        return headers.split(' ')[1], body
    assert load()[0] == '200' and b'.css' in load()[1]
    if proxy.mode == 'chained':
        # the filter may fail, the malware scan of the web proxy may not
        proxy.stop_filter()
        status, body = load()
        assert status == '200' and b'.css' not in body
        proxy.stop_scan()
        assert load()[0] == '500'
        return
    proxy.stop_scan()
    status, body = load()
    assert status == '200' and b'.css' in body
    proxy.stop_suricata()
    for _ in range(60):
        status, body = load()
        if status != '200':
            break
        time.sleep(1)
    assert status == '503' and 'Schutz ausgefallen'.encode() in body
    proxy.stop_filter()
    status, body = load()
    assert status == '500' and b'News' not in body


def test_not_for_every_client(proxy):
    """ chosen networks: the pages of all others stay as they are """
    file = proxy.folder / 'icapd.json'
    before = file.read_text()
    for change, filtered in (({'clients_exempt': ['127.0.0.1']}, False), ({'clients': ['127.0.0.0/8']}, True), ({'clients': ['192.0.2.0/24']}, False)):
        file.write_text(json.dumps(dict(json.loads(before), **change)))
        for _ in range(60):
            if (b'.bergfried-test/' in proxy.get('news.example', '/')[1]) == filtered:
                break
            time.sleep(0.5)
        else:
            pytest.fail('%s has no effect' % change)
    file.write_text(before)
    time.sleep(12)


def test_url_rules(proxy):
    """ the answer depends on client and address; the change applies without a restart """
    name = json.loads((proxy.folder / 'icapd.json').read_text())
    path = '/fragment'
    assert b'403' not in proxy.get('news.example', path)[0].encode()

    def write(networks):
        file = proxy.folder / 'url_rules.json'
        file.write_text(json.dumps({'policies': [{'name': 'Azubis & Co', 'networks': networks, 'log': True, 'rules': [
            ['allow', 'news.example', '/file.bin'], ['block', 'example', '/f*']]}]}))
        file.chmod(0o644)
        time.sleep(6)
    write(['127.0.0.0/8'])
    headers, body = proxy.get('news.example', path, 'document', '-H', 'Accept-Language: de')
    assert ' 403' in headers.split('\r\n')[0] and b'Seite gesperrt' in body and b'Azubis &amp; Co' in body
    # no page for scripts and images; the exception; sites the HTML filter leaves alone are no exception
    assert proxy.get('news.example', path, 'image')[1] == b''
    assert len(proxy.get('news.example', '/file.bin', 'empty')[1]) == 3000000
    assert ' 403' in proxy.get('www.shop.example', path)[0].split('\r\n')[0]
    lines = [json.loads(x) for x in open(name['url_events'])]
    assert [(x['host'], x['rule'], x['src']) for x in lines] == [
        ('news.example', 'example/f*', '127.0.0.1'), ('www.shop.example', 'example/f*', '127.0.0.1')]
    # single malicious addresses, the rest of the site stays
    (proxy.folder / 'links.txt').write_text('news.example/fragment\nnews.example/file.bin\n')
    (proxy.folder / 'links.txt').chmod(0o644)
    file = proxy.folder / 'url_rules.json'
    file.write_text(json.dumps({'policies': [{'name': 'A', 'networks': ['127.0.0.0/8'], 'log': True, 'rules': [['allow', 'news.example', '/file.bin']]}],
                                'links': [{'name': 'Threat protection: x', 'list': 'URLhaus', 'networks': ['127.0.0.0/8'], 'log': True, 'files': [str(proxy.folder / 'links.txt')]}]}))
    time.sleep(6)
    headers, body = proxy.get('news.example', path + '?a=1', 'document', '-H', 'Accept-Language: de')
    assert ' 403' in headers.split('\r\n')[0] and 'Gefährliche Adresse'.encode() in body and b'URLhaus' in body
    assert ' 403' not in proxy.get('news.example', '/')[0].split('\r\n')[0] and len(proxy.get('news.example', '/file.bin', 'empty')[1]) == 3000000
    line = json.loads(open(name['url_events']).readlines()[-1])
    assert (line['policy'], line['rule'], line['host']) == ('Threat protection: x', 'URLhaus', 'news.example')
    write(['10.0.0.0/8'])
    assert ' 403' not in proxy.get('news.example', path)[0].split('\r\n')[0]


def test_fake_pages(proxy):
    """ the page of a brand at another address: warning with a way on, or only a line in the log """
    warn = proxy.mode == 'alone'
    german = ('-H', 'Accept-Language: de')

    def events():
        file = proxy.folder / 'url_events.jsonl'
        return [(x['host'], x['action'], x['rule']) for x in map(json.loads, file.read_text().splitlines()) if x['policy'] == 'Fake sign-in pages'] if file.exists() else []
    # the genuine one, and a normal page at the same kind of address
    assert b'Netflix - Login' in proxy.get('www.netflix.com', '/fake')[1] and b'News' in proxy.get('konto.pages.dev', '/')[1] and events() == []
    headers, body = proxy.get('konto.pages.dev', '/fake/login?x=1', 'document', *german)
    if not warn:
        assert b'Netflix - Login' in body and b'type=password' in body and len(body) > 300000
        [(host, action, rule)] = events()
        assert (host, action) == ('konto.pages.dev', 'alert') and 'Netflix' in rule and 'free web space' in rule
        assert proxy.get('konto.pages.dev', '/send', 'document', '--data', 'p=secret')[1] == b'8'
        assert events()[1][2].startswith('data sent')
        return
    assert ' 403' in headers.split('\r\n')[0] and 'gefälschte Seite'.encode() in body and b'<b>konto.pages.dev</b>' in body
    # nothing goes there, no form and no script
    headers, body = proxy.get('konto.pages.dev', '/send', 'document', '--data', 'p=secret')
    assert ' 403' in headers.split('\r\n')[0] and b'Probably a fake page' in body
    assert proxy.get('konto.pages.dev', '/x.js', 'script')[1] == b''
    # only with the key of the page, and only somebody who clicks
    link = re.search(rb'href="(/\.bergfried-test/trust/[0-9a-f]{32}\?[^"]*)"', proxy.get('konto.pages.dev', '/fake/login?x=1')[1]).group(1).decode()
    proxy.get('konto.pages.dev', link, 'empty')
    proxy.get('konto.pages.dev', '/.bergfried-test/trust/%s?/' % ('0' * 32))
    assert ' 403' in proxy.get('konto.pages.dev', '/fake/login')[0].split('\r\n')[0]
    assert 'location: /\r' in proxy.get('konto.pages.dev', link.split('?')[0] + '?//evil.example/')[0].lower() + '\r'
    headers, _ = proxy.get('konto.pages.dev', link)
    assert ' 302' in headers.split('\r\n')[0] and 'location: /fake/login?x=1' in headers.lower()
    assert b'Netflix - Login' in proxy.get('konto.pages.dev', '/fake/login?x=1')[1]
    assert events()[-1][1:] == ('alert', events()[-1][2]) and events()[-1][2].startswith('opened anyway')
    # the field comes later: a script tells, the page is loaded again
    headers, body = proxy.get('neu.pages.dev', '/fake/late')
    script = re.search(rb'src="https://neu\.pages\.dev:\d+(/\.bergfried-test/[0-9a-f]+-form\.js)"', body).group(1).decode()
    assert ' 200' in headers.split('\r\n')[0] and '/.bergfried-test/' in headers.split('ontent-Security-Policy:')[1].split('\r\n')[0]
    assert b"'/.bergfried-test/form'" in proxy.get('neu.pages.dev', script, 'script')[1]
    assert ' 204' in proxy.get('konto.pages.dev', '/.bergfried-test/form', 'empty', '-X', 'POST')[0].split('\r\n')[0]
    assert ' 205' in proxy.get('neu.pages.dev', '/.bergfried-test/form', 'empty', '-X', 'POST')[0].split('\r\n')[0]
    assert ' 403' in proxy.get('neu.pages.dev', '/fake/late')[0].split('\r\n')[0]
    # a normal site that was broken into: the page is through before its end is known, what is entered is not. The rest of the site stays
    assert b'nflxext' in proxy.get('club.example', '/fake/end', encoding='identity')[1]
    assert ' 403' in proxy.get('club.example', '/fake/send', 'document', '--data', 'p=secret')[0].split('\r\n')[0]
    assert ' 200' in proxy.get('club.example', '/')[0].split('\r\n')[0]


def test_filter_down(proxy):
    proxy.stop_filter()
    headers, body = proxy.get('news.example', '/')
    assert body == PAGE.encode() or gzip.decompress(body) == PAGE.encode()


POLICIES = """<opnsense><interfaces><lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan></interfaces><OPNsense>
<BergfriedTls><enabled>1</enabled><fail_closed>proxy,malware</fail_closed></BergfriedTls><BergfriedHtmlFilter><enabled>%s</enabled></BergfriedHtmlFilter>
<Bergfried><general><enabled>1</enabled></general><security>
<policy uuid="aaaaaaaa-0000-0000-0000-000000000001"><enabled>1</enabled><sequence>10</sequence><name>Azubis</name><interfaces>lan</interfaces>
  <network>lan</network><users>group:azubis</users><log>1</log><urls>block example.com/games
# comment

allow https://Example.com/x
*.example.net/*.exe
block exa mple</urls></policy>
<policy uuid="aaaaaaaa-0000-0000-0000-000000000002"><enabled>1</enabled><sequence>20</sequence><name>Alle</name><interfaces>lan</interfaces>
  <network>any</network><log>0</log><urls>block example.org</urls></policy>
</security></Bergfried></OPNsense></opnsense>"""


def test_url_rules_of_policies(tmp_path, monkeypatch):
    class Logons:
        prefixes = ('user', 'group')
        # as os-bergfried-identity returns them
        addresses = {'192.168.40.7/32', '10.0.0.1/32', 'fd00::1/128'}

        def resolve(self, entries):
            return set(self.addresses), []
    monkeypatch.setattr(compiler, 'load_sources', lambda _: {'user': Logons(), 'group': Logons()})
    output = tmp_path / 'html' / 'url_rules.json'
    monkeypatch.setenv('BERGFRIED_URL_RULES', str(output))

    def run(html='1'):
        filename = render_policy(tmp_path, POLICIES % html)
        return compiler.compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver(
            load_policy(filename)['interfaces']))[0]
    status = run()
    policies = json.loads(output.read_text())['policies']
    assert policies[0]['networks'] == ['192.168.40.7/32'] and policies[0]['log']
    assert policies[0]['rules'] == [['block', 'example.com', '/games'], ['allow', 'example.com', '/x'],
                                    ['block', '*.example.net', '/*.exe']]
    assert policies[1] == {'name': 'Alle', 'networks': ['0.0.0.0/0', '::/0'], 'log': False, 'rules': [['block', 'example.org', '']]}
    assert status['security_notes'] == {'aaaaaaaa-0000-0000-0000-000000000001': ['URL rules: line not understood: block exa mple'],
                                        'aaaaaaaa-0000-0000-0000-000000000002': []}
    Logons.addresses = set()
    assert any('the HTML filter, it is switched off' in x for x in run('0')['security_notes']['aaaaaaaa-0000-0000-0000-000000000002'])
    assert [x['name'] for x in json.loads(output.read_text())['policies']] == ['Alle']


def test_names_of_policies(tmp_path, monkeypatch):
    """ what the policies block by name also counts for the request inside of the connection """
    output = tmp_path / 'html' / 'url_rules.json'
    monkeypatch.setenv('BERGFRIED_URL_RULES', str(output))
    policy = '''<policy uuid="cccccccc-0000-0000-0000-00000000000%d"><enabled>1</enabled><sequence>%d</sequence><action>%s</action><traffic>outbound</traffic>
<interfaces>lan</interfaces><network>%s</network><selectors>custom:eeeeeeee-0000-0000-0000-00000000000%d</selectors><log>1</log><description>%s</description></policy>'''
    objects = '<objects>%s</objects>' % ''.join('<object uuid="eeeeeeee-0000-0000-0000-00000000000%d"><enabled>1</enabled><name>o%d</name><domains>%s</domains></object>' % x for x in (
        (1, 1, '*.video.example,exact.example'), (2, 2, 'ok.video.example')))
    more = objects + '<policies>%s%s</policies><security>' % (policy % (1, 5, 'block', '192.168.40.0/25', 1, 'Video'), policy % (2, 6, 'pass', 'any', 2, 'Free'))

    def run(html='1'):
        filename = render_policy(tmp_path, POLICIES.replace('<security>', more) % html)
        compiler.compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver(load_policy(filename)['interfaces']))
        return json.loads(output.read_text())
    found = run()
    assert found['names'] == [{'networks': ['192.168.40.0/25'], 'names': ['*.video.example', 'exact.example'], 'name': 'Video', 'log': True}]
    assert found['allowed'] == [{'networks': ['0.0.0.0/0', '::/0'], 'names': ['ok.video.example']}]
    assert 'names' not in run('0')


def test_lists_of_addresses(tmp_path, monkeypatch):
    """ the lists of the threat protection and of a policy of its own """
    lists = tmp_path / 'state' / 'lists' / 'threat'
    lists.mkdir(parents=True)
    for name, version in ('malware-links', 'a' * 64), ('phishing-links', 'b' * 64):
        (lists / (name + '.txt')).write_text('github.com/evil/%s\n' % name)
        (lists / (name + '.json')).write_text(json.dumps({'digest': version, 'count': 1, 'last_success': time.time()}))
    webfilter = os.path.join(HERE, '..', '..', 'bergfried-webfilter', 'src', 'opnsense')
    monkeypatch.setenv('BERGFRIED_CATALOG_THREAT', os.path.join(webfilter, 'data', 'bergfried', 'catalog', 'threat.json'))
    import lib.providers
    monkeypatch.setattr(lib.providers, '__path__', list(lib.providers.__path__) + [os.path.join(webfilter, 'scripts', 'bergfried', 'lib', 'providers')])
    output = tmp_path / 'html' / 'url_rules.json'
    monkeypatch.setenv('BERGFRIED_URL_RULES', str(output))
    more = '''<threat><enabled>1</enabled><outbound_interfaces>lan</outbound_interfaces><lists>malware-links,phishing-links</lists></threat>
<policies><policy uuid="cccccccc-0000-0000-0000-000000000001"><enabled>1</enabled><sequence>5</sequence><action>block</action><traffic>outbound</traffic><interfaces>lan</interfaces>
<network>192.168.40.0/25</network><selectors>threat:malware-links</selectors><log>0</log><description>Own</description></policy></policies><security>'''

    def run(html='1'):
        filename = render_policy(tmp_path, POLICIES.replace('<security>', more) % html)
        status = compiler.compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver(load_policy(filename)['interfaces']))[0]
        return status['policies'], json.loads(output.read_text()).get('links', [])
    status, links = run()
    assert [(x['name'], x['list'], x['networks'], x['log']) for x in links] == [
        ('Threat protection: botnet and malware', 'URLhaus', ['0.0.0.0/0', '::/0'], True),
        ('Threat protection: botnet and malware', 'OpenPhish, IPThreat, PhishTank', ['0.0.0.0/0', '::/0'], True),
        ('Own', 'URLhaus', ['192.168.40.0/25'], False)]
    assert status['bergfried-threat-out']['layers'] == ['url'] and status['bergfried-threat-out']['entries'] == 2
    assert not status['bergfried-threat-out']['warnings']
    copies = {x['files'][0] for x in links}
    assert len(copies) == 2 and all(os.stat(x).st_mode & 0o777 == 0o644 for x in copies)
    # a new version is a new file, the old one goes
    (lists / 'malware-links.json').write_text(json.dumps({'digest': 'c' * 64, 'count': 1, 'last_success': time.time()}))
    assert {x['files'][0] for x in run()[1]} != copies and len([x for x in os.listdir(output.parent) if x.startswith('links-')]) == 2
    # nothing to see without the HTML filter: only who asked for it gets a note
    more = more.replace('<lists>', '<lists>drop,')
    status, links = run('0')
    assert not links and not [x for x in os.listdir(output.parent) if x.startswith('links-')]
    assert 'HTML filter' not in str(status['bergfried-threat-out']['warnings']) and 'need the HTML filter' in ' '.join(status['cccccccc-0000-0000-0000-000000000001']['warnings'])


def test_url_events(tmp_path):
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    log = tmp_path / 'url_events.jsonl'
    log.write_text('{"time": 5, "src": "192.168.40.7", "host": "example.com", "policy": "Azubis", "rule": "example.com/games"}\nbroken\n')
    events = Collector(str(tmp_path), {'policies': []}, {}, {'192.168.40.7': {'user': 'max'}}, url_events=str(log)).url()
    assert [(x['layer'], x['action'], x['user'], x['dst'], x['detail'], x['policy']) for x in events] == [
        ('url', 'block', 'max', 'example.com', 'example.com/games', 'Azubis')]


def _ips_events(folder):
    name = folder / 'ips_events.jsonl'
    return [json.loads(x) for x in name.read_text().splitlines()] if name.exists() else []


def _wait(condition, seconds=10):
    for _ in range(seconds * 10):
        if condition():
            return True
        time.sleep(0.1)
    return False


@pytest.mark.parametrize('proxy', ['inspected'], indirect=True)
def test_intrusion_prevention(proxy):
    """ Squid decrypts, bergfried-icapd shows it to a real Suricata, its verdict comes back """
    # only reported, the body of the request arrives unchanged
    headers, body = proxy.get('news.example', '/echo', 'empty', '--data', 'secret=1&x=' + 'y' * 5000)
    assert body == b'secret=1&x=' + b'y' * 5000
    assert _wait(lambda: _ips_events(proxy.folder))
    event = _ips_events(proxy.folder)[0]
    assert (event['src'], event['host'], event['sid'], event['blocked']) == ('127.0.0.1', 'news.example', 1000000103, False)
    assert proxy.get('news.example', '/fragment')[1]
    # a rule for requests: from now on this client does not reach the server any more
    proxy.get('ads.example', '/gate.php?id=1', 'empty')
    assert _wait(lambda: len(_ips_events(proxy.folder)) == 2)
    headers, body = proxy.get('ads.example', '/')
    assert '403' in headers.split('\r\n')[0] and b'Test beacon' in body
    assert proxy.get('news.example', '/fragment')[1]
    # a rule for answers: the transfer is cut while it is running
    headers, body = proxy.get('www.shop.example', '/malware', 'empty', timeout='20')
    assert b'EVIL-PAYLOAD' in body and not body.endswith(b'END')
    assert [x['signature'] for x in _ips_events(proxy.folder)] == ['Test post', 'Test beacon', 'Test download']


@pytest.mark.parametrize('proxy', ['waiting'], indirect=True)
def test_waits_for_the_verdict(proxy):
    """ the content goes through Suricata: nothing of an attack arrives, not even the first time """
    headers, body = proxy.get('ads.example', '/gate.php?id=1', 'document')
    assert '403' in headers.split('\r\n')[0] and b'Test beacon' in body
    assert not [x for x in Origin.seen if 'gate.php' in str(x)]
    # one request, not the whole server
    assert proxy.get('ads.example', '/')[0].startswith('HTTP/1.1 200')
    headers, body = proxy.get('www.shop.example', '/malware', 'empty', timeout='20')
    assert b'EVIL-PAYLOAD' not in body and not body.endswith(b'END')
    # reported only: arrives, both directions unchanged
    data = 'secret=1&x=' + 'y' * 100000
    assert proxy.get('news.example', '/echo', 'empty', '--data', data)[1] == data.encode()
    assert _wait(lambda: len(_ips_events(proxy.folder)) >= 3)
    assert [(x['signature'], x['blocked']) for x in _ips_events(proxy.folder)] == [
        ('Test beacon', True), ('Test download', True), ('Test post', False)]
    times = []
    for _ in range(20):
        start = time.time()
        assert proxy.get('news.example', '/fragment')[1]
        times.append(time.time() - start)
    print('with curl and Squid: %.0f ms' % (sorted(times)[10] * 1000))
    assert sorted(times)[10] < 0.2


@pytest.mark.parametrize('proxy', ['waiting'], indirect=True)
def test_hardening(proxy):
    """ load, large, packed and scattered content, a crash in the middle of a transfer """
    for path in ('/evil/gzip', '/evil/gzip-chunked', '/evil/scattered'):
        code, body, _ = proxy.fetch(path)
        assert code == 403 and b'EVIL' not in body, path
    # far behind in a large file: the beginning is on its way, the rest does not come
    code, body, error = proxy.fetch('/evil/late')
    assert b'EVIL' not in body and error and len(body) < 900000
    code, body, error = proxy.fetch('/large')
    assert (code, len(body), error) == (200, 20_000_000, 0)
    # many at once: nothing gets lost, nothing gets through
    with ThreadPoolExecutor(50) as pool:
        found = list(pool.map(lambda x: proxy.fetch('/evil/scattered' if x % 10 == 0 else '/page'), range(300)))
    # On a slow machine the transfer may be on its way already, then it is cut off before the payload is complete.
    # Squid does not report that as an error when the length was not known.
    assert all(b'EVIL-PAYLOAD' not in x[1] and (x[0] == 403 or x[2] or len(x[1]) < 2012) for x in found[::10]), [(x[0], len(x[1]), x[2]) for x in found[::10]]
    assert all(x[0] == 200 and len(x[1]) == 20000 for i, x in enumerate(found) if i % 10)
    # many cut transfers do not make Squid leave the inspection out
    assert all(proxy.fetch('/evil/late')[2] for _ in range(15))
    assert proxy.fetch('/page')[0] == 200 and proxy.fetch('/evil/gzip')[0] == 403
    # Suricata dies while something is transferred
    with ThreadPoolExecutor(1) as pool:
        transfer = pool.submit(proxy.fetch, '/slow-large')
        time.sleep(1.5)
        proxy.stop_suricata()
        code, body, error = transfer.result()
    # cut off; whether the browser hears of it depends on whether the length was known
    assert code == 200 and len(body) < 600000, (code, len(body), error)
    start = time.time()
    assert [proxy.fetch('/page')[0] for _ in range(5)] == [503] * 5
    assert time.time() - start < 4
    proxy.start_suricata()
    assert _wait(lambda: proxy.fetch('/page')[0] == 200, 60)
    assert proxy.fetch('/evil/gzip')[0] == 403


def test_rules_for_decrypted_traffic():
    def one(header, options='msg:"x"; sid:1;'):
        return inspection.convert(['%s (%s)' % (header, options)])
    assert one('drop http $HOME_NET any -> any any') == (['alert http $HOME_NET any -> any any (gid:3301; msg:"x"; sid:1;)'], 1)
    assert one('alert tcp [10.0.0.0/8, 192.168.0.0/16] any -> any [80,8080]')[0]
    assert one('alert tcp any any -> any 1024:')[0] == one('alert tcp any any -> any 1024:')[0]
    for header, used in (('any 443 -> any 25', False), ('any 25 -> any [443,8443]', False), ('any 25 -> any 1:100', True),
                         ('any 25 -> any !80', False), ('any 25 -> any ![25,110]', True), ('any 25 -> any $HTTP_PORTS', True)):
        assert bool(one('alert tcp ' + header)[0]) == used, header
    for protocol in ('tls', 'dns', 'udp', 'smb', 'http2'):
        assert not one('alert %s any any -> any any' % protocol)[0]


def test_inspection_backend(tmp_path):
    rules = tmp_path / 'ips.rules'
    rules.write_text(IPS_RULES)
    backend = inspection.Backend(str(tmp_path / 'inspection'), str(rules))
    policy = {'extensions': {'BergfriedHtmlFilter': {'enabled': '1'}, 'BergfriedTls': {'enabled': '1'}}}
    backend.compile(policy, {}, None, '')
    assert not (tmp_path / 'inspection').exists()
    # does not need the filter for pages
    policy['extensions']['BergfriedHtmlFilter'] = {'enabled': '0', 'ips': '1'}
    backend.compile(policy, {}, None, '')
    state = json.loads((tmp_path / 'inspection' / 'state.json').read_text())
    assert (state['rules'], state['blocking']) == (4, 3)
    policy['extensions']['BergfriedTls']['enabled'] = '0'
    backend.compile(policy, {}, None, '')
    assert json.loads((tmp_path / 'inspection' / 'state.json').read_text())['rules'] == 0


REAL = os.environ.get('BERGFRIED_ET_ARCHIVE_TEST', '')


@pytest.mark.skipif(not REAL or not shutil.which('suricata'), reason='BERGFRIED_ET_ARCHIVE_TEST or Suricata missing')
def test_real_rules_for_decrypted_traffic(tmp_path):
    """ the complete rules of Emerging Threats, as the profile for clients uses them """
    from lib import ips
    with open(REAL, 'rb') as handle:
        rules = ips.parse_archive(handle.read())
    chosen, helpers = ips.select(rules, 'clients')
    lines = []
    for rule in chosen:
        lines += ips.render(rule, 0, '[192.168.1.0/24]', 'drop' if ips.blocks(rule, 'clients') else 'alert')
    for rule in helpers:
        lines += ips.render(rule, 0, '[192.168.1.0/24]', 'alert', helper=True)
    used, blocking = inspection.convert(lines)
    (tmp_path / 'inspection.rules').write_text('\n'.join(used) + '\n')
    config = inspection.Backend(str(tmp_path)).config(suricata='/etc/suricata')
    (tmp_path / 'suricata.yaml').write_text(config.replace('- console:\n        enabled: no', '- console:\n        enabled: yes'))
    before = time.time()
    result = subprocess.run(['suricata', '-T', '-v', '-c', str(tmp_path / 'suricata.yaml'), '-l', str(tmp_path)],
                            capture_output=True, text=True)
    output = result.stdout + result.stderr
    loaded = re.search(r'(\d+) rules successfully loaded, (\d+) rules failed', output)
    assert loaded, output[-3000:]
    memory = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    print('%d of %d rules concern HTTP, %d block; %s; %.0f s, at most %d MB' % (
        len(used), len(lines), blocking, loaded.group(0), time.time() - before, memory))
    assert len(used) > 5000 and blocking > 1000
    assert int(loaded.group(2)) <= len(used) * 0.01, [x for x in output.splitlines() if x.startswith('E:')][:10]


def test_choice_what_passes(env):
    """ the choice of the page TLS inspection in the web proxy and the service """
    settings, fetched, tmp_path = env
    xml = CONFIG.replace('<youtube>1<', '<ips>1</ips><youtube>1<').replace('<enable>0</enable>', '<enable>1</enable>')

    def result(choice):
        text = xml.replace('<fail_closed>proxy,malware</fail_closed>', '' if choice is None else '<fail_closed>%s</fail_closed>' % choice)
        include = render(text, 'squid.conf')
        found = dict(re.findall(r'^icap_service (\S+) .* bypass=(\S+)$', include, re.M))
        (tmp_path / 'inspection').mkdir(exist_ok=True)
        (tmp_path / 'inspection' / 'state.json').write_text('{"rules": 5}')
        htmlfilter.apply(settings(text))
        assert (' response_mod' in include) != ('bergfried_scan' in found)
        return found, json.loads((tmp_path / 'state' / 'icapd.json').read_text())['ips_required']
    names = ['bergfried_html_req', 'bergfried_html_res', 'bergfried_ips_req', 'bergfried_ips_res']
    # as before the choice existed
    assert result('proxy,malware') == (dict.fromkeys(names, 'on'), False)
    found, required = result('proxy,malware,attacks,urls')
    assert required and found == dict(dict.fromkeys(names, 'off'), bergfried_html_res='on')
    # nothing chosen: OPNsense leaves empty fields out
    assert result(None) == result('') == (dict(dict.fromkeys(names, 'on'), bergfried_scan='on'), False)
    assert result('urls')[0] == {'bergfried_html_req': 'off', 'bergfried_html_res': 'on', 'bergfried_ips_req': 'on',
                                            'bergfried_ips_res': 'on', 'bergfried_scan': 'on'}
    # only the malware scan is left, still with a choice
    text = CONFIG.replace('<fail_closed>proxy,malware</fail_closed>', '<fail_closed>malware</fail_closed>').replace('<enabled>1</enabled><ads>', '<enabled>0</enabled><ads>').replace('<enable>0</enable>', '<enable>1</enable>')
    assert 'icap_service' not in render(text, 'squid.conf')
    text = render(text.replace('>malware<', '>proxy<'), 'squid.conf')
    assert 'adaptation_access bergfried_scan allow bergfried_html_src' in text and 'bergfried_html_req' not in text
    # it passes through our service, which then has to run even without the filter
    without = CONFIG.replace('<fail_closed>proxy,malware</fail_closed>', '<fail_closed>proxy</fail_closed>').replace('<enabled>1</enabled><ads>', '<enabled>0</enabled><ads>').replace('<enable>0</enable>', '<enable>1</enable>')
    assert '="YES"' in render(without, 'rc.conf.d') and htmlfilter.service_wanted(settings(without))
    assert json.loads(render(without, 'htmlfilter.json').split('#}')[-1])['scan'].startswith('icap://')
    # the number of rules changes later
    htmlfilter.apply(settings(xml.replace('<fail_closed>proxy,malware</fail_closed>', '<fail_closed>attacks</fail_closed>')))
    (tmp_path / 'inspection' / 'state.json').write_text('{"rules": 0}')
    htmlfilter.inspect(settings(xml.replace('<fail_closed>proxy,malware</fail_closed>', '<fail_closed>attacks</fail_closed>')))
    assert json.loads((tmp_path / 'state' / 'icapd.json').read_text())['ips_required'] is False


def test_inspection_without_the_filter(env):
    settings, fetched, tmp_path = env
    xml = CONFIG.replace('<BergfriedHtmlFilter>\n    <enabled>1</enabled>', '<BergfriedHtmlFilter><ips>1</ips><enabled>0</enabled>')
    assert xml != CONFIG
    for name in ('rc.conf.d', 'rc.conf.d.inspection'):
        assert '="YES"' in render(xml, name) and ('="NO"' in render(CONFIG, name)) == (name == 'rc.conf.d.inspection')
    for text in (xml, xml.replace('<enable>0</enable>', '<enable>1</enable>')):
        include = render(text, 'squid.conf')
        assert 'bergfried_html_req' not in include and 'bergfried_html_res' not in include and 'store_miss' not in include
        assert re.search(r'^adaptation_access bergfried_ips_req allow bergfried_html_src !CONNECT$', include, re.M)
        chained = text != xml
        assert ('adaptation_service_chain bergfried_ips_res_chain response_mod bergfried_ips_res' in include) == chained
        assert 'adaptation_access bergfried_ips_res%s allow bergfried_html_src !bergfried_ips_media' % ('_chain' if chained else '') in include
    htmlfilter.apply(settings(xml))
    assert not fetched
    config = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
    assert (config['mirror']['device'], config['mirror']['output']) == ('/dev/tap3301', '/dev/tap3302')
    (tmp_path / 'tls_status.json').write_text('{"active": true}')
    status = htmlfilter.status(settings(xml))
    assert not status['enabled'] and not status['notes'] and status['inspection']['problem'] == 'rules'
    assert htmlfilter.status(settings())['inspection'] == {'enabled': False}


def test_events_of_decrypted_traffic(tmp_path):
    from lib import ips
    (tmp_path / 'ips.json').write_text(json.dumps({'groups': [{'policies': ['p1']}]}))
    line = {'time': 1000, 'src': '192.168.1.7', 'host': 'evil.example', 'sid': ips.BASE + 2000002, 'signature': 'ET MALWARE x',
            'severity': 1, 'blocked': True}
    events = tmp_path / 'ips.jsonl'
    events.write_text('')
    policy = {'policies': [], 'security': [{'uuid': 'p1', 'name': 'Office'}]}

    def collect():
        collector = Collector(str(tmp_path), policy, {}, filter_log='', eve_log='', cicap_log='', url_events='',
                              ips_events=str(events), now=2000)
        result = collector.decrypted()
        collector.save()
        return result
    collect()
    with open(events, 'a') as handle:
        handle.write(json.dumps(line) + '\n')
    event = collect()[0]
    assert (event['layer'], event['action'], event['policy'], event['dst'], event['severity']) == \
        ('ips', 'block', 'Office', 'evil.example', 1)
    assert event['detail'] == 'ET MALWARE x (2000002), decrypted'


@pytest.mark.skipif(not os.environ.get('BERGFRIED_REAL_LISTS') or not ICAPD, reason='BERGFRIED_REAL_LISTS or BERGFRIED_ICAPD missing')
def test_every_list_can_be_downloaded(tmp_path, monkeypatch):
    """ asks the real servers, so only a warning in the CI """
    monkeypatch.setattr(htmlfilter, 'STATE_DIR', str(tmp_path))
    lists = htmlfilter.Lists(catalog=os.path.join(SRC, 'data', 'bergfried', 'htmlfilter', 'lists.json'))
    for key in lists.catalog:
        lists.refresh(key)
        print('%-24s %6s %s' % (key, lists.meta[key].get('count', '-'), lists.meta[key].get('error') or ''))
    config = {'token': 'test', 'lists': [{'path': lists.path(x), 'hide': True, 'block': True} for x in lists.catalog if lists.available(x)]}
    (tmp_path / 'icapd.json').write_text(json.dumps(config))
    result = subprocess.run([ICAPD, '-t', '-c', str(tmp_path / 'icapd.json')], capture_output=True, text=True)
    print(result.stdout, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024, 'MB with all lists')
    assert result.returncode == 0 and not [x for x in lists.meta if lists.meta[x].get('error')]


@pytest.mark.skipif(not ICAPD, reason='bergfried-icapd not built')
def test_malware_scan_that_fails(tmp_path):
    """ its failure must not stop the traffic: whatever the scanner does, the original arrives, and what it changes, too """
    import socketserver
    mode = {}

    class Scanner(socketserver.StreamRequestHandler):
        def handle(self):
            head = b''
            while not head.endswith(b'\r\n\r\n'):
                head += self.rfile.readline()
            assert b'Preview' not in head and b'/avscan ICAP' in head
            mode['allowed'] = b'Allow: 204' in head
            if mode['now'] == 'early':
                return self.wfile.write(b'ICAP/1.0 500 Server error\r\nConnection: close\r\n\r\n')
            size = int(re.search(rb'res-body=(\d+)', head).group(1))
            self.rfile.read(size)
            body = b''
            while True:
                count = int(self.rfile.readline(), 16)
                body += self.rfile.read(count)
                self.rfile.readline()
                if not count:
                    break
            mode['body'] = body
            if mode['now'] == 'found':
                page = b'HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\n\r\n'
                self.wfile.write(b'ICAP/1.0 200 OK\r\nConnection: keep-alive\r\nEncapsulated: res-hdr=0, res-body=%d\r\n\r\n%s5\r\nvirus\r\n0\r\n\r\n' % (len(page), page))
            elif mode['now'] != 'silent':
                self.wfile.write(b'ICAP/1.0 %s\r\n\r\n' % (b'204 Unmodified' if mode['now'] == 'clean' else b'500 Server error'))
    server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Scanner)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as free:
        free.bind(('127.0.0.1', 0))
        port = free.getsockname()[1]
    (tmp_path / 'icapd.json').write_text(json.dumps({'listen': '127.0.0.1:%d' % port, 'token': 'test', 'scan': 'icap://127.0.0.1:%d/avscan' % server.server_address[1]}))
    icapd = subprocess.Popen([ICAPD, '-c', str(tmp_path / 'icapd.json')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ask(body, known=True, allow=False):
        request = b'GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n'
        response = b'HTTP/1.1 200 OK\r\n%s\r\n' % (b'Content-Length: %d\r\n' % len(body) if known else b'')
        with socket.create_connection(('127.0.0.1', port), 20) as s:
            s.settimeout(20)
            s.sendall(b'RESPMOD icap://127.0.0.1/scan-response ICAP/1.0\r\nHost: x\r\n%sPreview: 0\r\nEncapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n%s%s0\r\n\r\n' % (
                b'Allow: 204\r\n' if allow else b'', len(request), len(request) + len(response), request, response))
            f = s.makefile('rb')
            assert f.readline() == b'ICAP/1.0 100 Continue\r\n' and f.readline() == b'\r\n'
            s.sendall(b'%x\r\n%s\r\n0\r\n\r\n' % (len(body), body))
            status = f.readline()
            sizes = [f.readline()]
            while sizes[-1] != b'\r\n':
                sizes.append(f.readline())
            if b' 204 ' in status:
                return 204, b''
            offset = int(re.search(rb'res-body=(\d+)', b''.join(sizes)).group(1))
            head, got = f.read(offset), b''
            while True:
                count = int(f.readline(), 16)
                got += f.read(count)
                f.readline()
                if not count:
                    return int(head.split()[1]), got
    try:
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', port), 1).close()
                break
            except OSError:
                time.sleep(.05)
        for size in (10, 3000000):
            body = os.urandom(size)
            for now in ('clean', 'broken', 'early', 'silent'):
                for known in (True, False):
                    mode['now'] = now
                    assert ask(body, known) == (200, body), (size, now, known)
                    assert mode['allowed'] == known
                assert ask(body, allow=True) in ((204, b''), (200, body)), (size, now)
            assert mode['body'] == body
            mode['now'] = 'found'
            assert ask(body) == ask(body, False) == (403, b'virus')
        # too large to keep: scanned all the same, but nothing left to go on with
        body = bytes(17 << 20)
        assert ask(body) == (403, b'virus') and not mode['allowed']
        server.shutdown()
        server.server_close()
        assert ask(b'nobody there') == (200, b'nobody there')
    finally:
        icapd.kill()
        icapd.wait()
