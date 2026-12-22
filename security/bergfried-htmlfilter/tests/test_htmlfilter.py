"""
Tests for os-bergfried-htmlfilter. With BERGFRIED_ICAPD (path of the built
bergfried-icapd), squid, openssl and curl a real Squid decrypts a page and
sends it through the filter, alone and behind a second ICAP service.
"""
import gzip
import http.server
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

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
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.events import Collector  # noqa: E402
from test_compiler import render as render_policy, traverse  # noqa: E402
import htmlfilter  # noqa: E402

ICAPD = os.environ.get('BERGFRIED_ICAPD', '')
CONFIG = """
<opnsense><OPNsense>
  <proxy><forward><icap><enable>0</enable><ResponseURL>icap://[::1]:1344/avscan</ResponseURL></icap></forward></proxy>
  <BergfriedTls><enabled>1</enabled></BergfriedTls>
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
    assert all(x['hide'] and x['block'] for x in config['lists'])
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
    for base, dirs, files in os.walk(tmp_path / 'state'):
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

PAGE = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>News</title><script>var a</script></head>' \
       '<body><div class="cookie-banner">Grüße</div>%s</body></html>' % ('<p>text</p>' * 20000)


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        Origin.seen.append((self.headers.get('Host'), self.path, self.headers.get('Accept-Encoding')))
        kind, body, extra = 'text/html; charset=utf-8', PAGE.encode(), {}
        if self.path == '/slow':
            # a page that never ends: its start has to arrive at once
            self.send_response(200)
            self.send_header('Content-Type', kind)
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for piece in (b'<!doctype html><html><head><title>x</title></head><body>first', b'second'):
                self.wfile.write(b'%x\r\n%s\r\n' % (len(piece), piece))
                self.wfile.flush()
                time.sleep(3)
            self.wfile.write(b'0\r\n\r\n')
            return
        if self.path == '/fragment':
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
        body = b'%d' % len(data)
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

    def run(self):
        while True:
            try:
                conn = self.sock.accept()[0]
            except OSError:
                return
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


@pytest.fixture(params=['alone', 'chained'])
def proxy(request):
    if not ICAPD or not all(shutil.which(x) for x in ('squid', 'openssl', 'curl')) or not _certgen():
        pytest.skip('bergfried-icapd (BERGFRIED_ICAPD), squid with SSL bump, openssl or curl missing')
    d = pathlib.Path(tempfile.mkdtemp(prefix='bergfried-html-'))
    names = ['news.example', 'www.shop.example', 'ads.example', 'www.youtube.com']

    def cert(name, *extra):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(d / (name + '.key')),
                        '-out', str(d / (name + '.crt')), '-days', '2', '-subj', '/CN=' + name] + list(extra),
                       check=True, capture_output=True)
    cert('ca', '-addext', 'basicConstraints=critical,CA:TRUE')
    cert('srv', '-addext', 'subjectAltName=' + ','.join('DNS:' + x for x in names))
    (d / 'ca.pem').write_text((d / 'ca.key').read_text() + (d / 'ca.crt').read_text())
    (d / 'hosts').write_text('127.0.0.1 %s\n' % ' '.join(names))
    (d / 'src.acl').write_text('127.0.0.0/8\n')
    (d / 'list.txt').write_text('##.cookie-banner\n||ads.example^$third-party\n!#if cap_html_filtering\n'
                                '||www.youtube.com/youtubei/v1/player?$xhr,1p,replace=/"adPlacements"/"no_ads"/\n!#endif\n')
    port, icap_port, origin_port = _free_port(), _free_port(), _free_port()
    (d / 'icapd.json').write_text(json.dumps({
        'listen': '127.0.0.1:%d' % icap_port, 'token': 'test', 'youtube': True, 'exempt': ['shop.example'],
        'lists': [{'path': str(d / 'list.txt'), 'hide': True, 'block': True}], 'stats': str(d / 'stats.json'),
        'url_rules': str(d / 'url_rules.json'), 'url_events': str(d / 'url_events.jsonl')}))
    other = OtherService()
    other.start()
    config = CONFIG if request.param == 'alone' else CONFIG.replace('<enable>0</enable>', '<enable>1</enable>')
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
    try:
        for _ in range(40):
            if Proxy.get('news.example', '/fragment')[1]:
                break
            time.sleep(0.25)
        yield Proxy
    finally:
        for process in (squid, icapd):
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
        server.shutdown()
        server.server_close()
        other.sock.close()
        shutil.rmtree(d, ignore_errors=True)


def test_pages(proxy):
    headers, body = proxy.get('news.example', '/')
    page = body.decode()
    link = re.search(r'<title>News</title><link rel="stylesheet" href="(https://news.example:\d+(/\.bergfried-test/\w+\.css))"><script>', page)
    assert link, page[:300] + headers
    assert page.replace(link.group(0), '<title>News</title><script>') == PAGE
    # the origin was only asked for encodings the filter knows
    assert [x[2] for x in Origin.seen if x[1] == '/'] == ['gzip, br']
    headers, css = proxy.get('news.example', link.group(2), 'style')
    assert ' 200' in headers.split('\r\n')[0] and 'text/css' in headers
    assert b'.cookie-banner{display: none !important}' in css
    assert not any('bergfried' in x[1] for x in Origin.seen)
    # client without compression, content security policy
    headers, body = proxy.get('news.example', '/csp', encoding='identity')
    assert b'/.bergfried-test/' in body and "default-src 'none'; img-src 'self'; style-src-elem https://news.example:" in headers
    if proxy.mode == 'chained':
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
    body = proxy.get('news.example', '/slow', timeout='2', encoding='identity')[1]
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


def test_cache(proxy):
    # a changed page is not stored
    for _ in range(2):
        assert b'/.bergfried-test/' in proxy.get('news.example', '/cached')[1]
    assert [x[1] for x in Origin.seen].count('/cached') == 2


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
    write(['10.0.0.0/8'])
    assert ' 403' not in proxy.get('news.example', path)[0].split('\r\n')[0]


def test_filter_down(proxy):
    proxy.stop_filter()
    headers, body = proxy.get('news.example', '/')
    assert body == PAGE.encode() or gzip.decompress(body) == PAGE.encode()


POLICIES = """<opnsense><interfaces><lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan></interfaces><OPNsense>
<BergfriedTls><enabled>1</enabled></BergfriedTls><BergfriedHtmlFilter><enabled>%s</enabled></BergfriedHtmlFilter>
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
        addresses = {'192.168.40.7', '10.0.0.1'}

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
    assert policies[0]['networks'] == ['192.168.40.7'] and policies[0]['log']
    assert policies[0]['rules'] == [['block', 'example.com', '/games'], ['allow', 'example.com', '/x'],
                                    ['block', '*.example.net', '/*.exe']]
    assert policies[1] == {'name': 'Alle', 'networks': ['0.0.0.0/0', '::/0'], 'log': False, 'rules': [['block', 'example.org', '']]}
    assert status['security_notes'] == {'aaaaaaaa-0000-0000-0000-000000000001': ['URL rules: line not understood: block exa mple'],
                                        'aaaaaaaa-0000-0000-0000-000000000002': []}
    Logons.addresses = set()
    assert any('the HTML filter, it is switched off' in x for x in run('0')['security_notes']['aaaaaaaa-0000-0000-0000-000000000002'])
    assert [x['name'] for x in json.loads(output.read_text())['policies']] == ['Alle']


def test_url_events(tmp_path):
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    log = tmp_path / 'url_events.jsonl'
    log.write_text('{"time": 5, "src": "192.168.40.7", "host": "example.com", "policy": "Azubis", "rule": "example.com/games"}\nbroken\n')
    events = Collector(str(tmp_path), {'policies': []}, {}, {'192.168.40.7': {'user': 'max'}}, url_events=str(log)).url()
    assert [(x['layer'], x['action'], x['user'], x['dst'], x['detail'], x['policy']) for x in events] == [
        ('url', 'block', 'max', 'example.com', 'example.com/games', 'Azubis')]
