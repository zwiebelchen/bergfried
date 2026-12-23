"""
Sandbox: copies of downloads through a real Squid, and a server that answers like CAPEv2
"""
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import threading

import pytest

from test_htmlfilter import CONFIG, CORE, SPECIAL, SRC, Collector, _wait, env, htmlfilter, proxy, render  # noqa: F401
import sandbox
from lib.quarantine import Quarantine

XML = '<BergfriedSandbox><enabled>1</enabled><url>%s</url><token_secret>geheim</token_secret><kinds>program,office</kinds><threshold>7</threshold></BergfriedSandbox></OPNsense>'


class Cape(http.server.BaseHTTPRequestHandler):
    """ as web/apiv2/views.py of CAPEv2 answers """
    def log_message(self, *args):
        pass

    def reply(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_request(self, body=b''):
        s = self.server
        s.asked.append((self.path, self.headers.get('Authorization')))
        if self.headers.get('Authorization') != 'Token geheim':
            return self.reply({'detail': 'Invalid token.'}, 401)
        path = self.path.removeprefix('/apiv2')
        if path == '/tasks/create/file/':
            name = re.search(rb'filename="([^"]*)"', body).group(1).decode()
            content = body.split(b'\r\n\r\n', 1)[1].rsplit(b'\r\n--', 1)[0]
            if name.endswith('.odd'):
                return self.reply({'error': True, 'error_value': 'Error adding task to database', 'data': {}})
            s.tasks.append({'id': len(s.tasks) + 1, 'sha256': hashlib.sha256(content).hexdigest(), 'name': name, 'status': 'pending', 'malscore': None})
            return self.reply({'error': [], 'errors': [], 'data': {'task_ids': [s.tasks[-1]['id']], 'message': 'x'}})
        match = re.fullmatch(r'/tasks/(search/sha256|status|view)/(\w+)/', path)
        if match is None:
            return self.reply({}, 404)
        what, key = match.groups()
        if what == 'search/sha256':
            return self.reply({'error': [], 'data': [x for x in s.tasks if x['sha256'] == key]} if any(x['sha256'] == key for x in s.tasks) else {'data': [], 'error': False})
        task = s.tasks[int(key) - 1]
        self.reply({'error': False, 'data': task['status']} if what == 'status' else {'error': False, 'data': {k: v for k, v in task.items() if v is not None}})

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request(self.rfile.read(int(self.headers['Content-Length'])))


@pytest.fixture
def cape():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Cape)
    server.tasks, server.asked = [], []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = 'http://127.0.0.1:%d' % server.server_address[1]
    yield server
    server.shutdown()


@pytest.fixture
def place(tmp_path, monkeypatch, cape):
    (tmp_path / 'state' / 'files').mkdir(parents=True)
    (tmp_path / 'state' / 'stats').mkdir()
    (tmp_path / 'clamav').mkdir()
    monkeypatch.setattr(sandbox, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(sandbox, 'CLAMAV_DIR', str(tmp_path / 'clamav'))
    (tmp_path / 'config.xml').write_text(CONFIG.replace('</OPNsense>', XML % cape.url))
    return tmp_path, sandbox.load_settings(str(tmp_path / 'config.xml'))


def put(tmp_path, number, content, name='setup.exe', client='10.10.12.2'):
    base = tmp_path / 'state' / 'files' / ('5-1-%d' % number)
    base.with_suffix('.json').write_text(json.dumps({'time': 5, 'src': client, 'host': 'dl.example', 'name': name, 'kind': 'program'}))
    base.with_suffix('.file').write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def test_examined(place, cape):
    tmp_path, settings = place
    bad, good = put(tmp_path, 1, b'MZ bad\r\n--x\r\n', 'ev"il\r\nX: 1.exe'), put(tmp_path, 2, b'MZ good')
    files = sandbox.process(settings, now=1000)['files']
    assert {files[x]['state'] for x in (bad, good)} == {'running'}
    # what arrives is what was downloaded, and the copies are gone
    assert {x['sha256'] for x in cape.tasks} == {bad, good} and not os.listdir(tmp_path / 'state' / 'files')
    assert all('\n' not in x['name'] and '"' not in x['name'] for x in cape.tasks)
    for x in cape.tasks:
        x.update(status='reported', malscore=9.6 if x['sha256'] == bad else 1.2, detections=[{'family': 'Agent Tesla', 'details': []}] if x['sha256'] == bad else '')
    files = sandbox.process(settings, now=1060)['files']
    assert (files[bad]['state'], files[bad]['score'], files[bad]['family']) == ('malicious', 9.6, 'Agent Tesla') and files[good]['state'] == 'clean'
    assert (tmp_path / 'clamav' / 'bergfried-sandbox.hsb').read_text() == '%s:*:Sandbox.Agent_Tesla:73\n' % bad
    events = tmp_path / 'state' / 'stats' / 'sandbox_events.jsonl'
    assert [(json.loads(x)['src'], json.loads(x)['sha256']) for x in events.read_text().splitlines()] == [('10.10.12.2', bad)]
    # somebody else had it, too: told at once, without another examination
    put(tmp_path, 3, b'MZ bad\r\n--x\r\n', client='10.10.12.3')
    sandbox.process(settings, now=1120)
    assert [json.loads(x)['src'] for x in events.read_text().splitlines()] == ['10.10.12.2', '10.10.12.3'] and len(cape.tasks) == 2
    result = sandbox.status(settings)
    assert result['count'] == {'malicious': 1, 'clean': 1} and result['files'][0]['sha256'] == bad and len(result['files'][0]['clients']) == 2
    # switched off: nothing stays
    put(tmp_path, 4, b'MZ other')
    sandbox.process(dict(settings, enabled=False), now=1180)
    assert not os.listdir(tmp_path / 'state' / 'files') and not os.listdir(tmp_path / 'clamav')


def test_known_by_the_server(place, cape):
    tmp_path, settings = place
    digest = put(tmp_path, 1, b'MZ seen')
    cape.tasks.append({'id': 1, 'sha256': digest, 'status': 'reported', 'malscore': 8.0, 'detections': 'Emotet'})
    files = sandbox.process(settings, now=1000)['files']
    assert files[digest]['state'] == 'malicious' and files[digest]['family'] == 'Emotet' and len(cape.tasks) == 1


def test_errors(place, cape):
    tmp_path, settings = place
    digest = put(tmp_path, 1, b'MZ one')
    # the wrong token, and nothing about it in the answers
    state = sandbox.process(dict(settings, token='falsch'), now=1000)
    assert state['error'] == 'the server refuses the token' and state['files'][digest]['state'] == 'waiting' and (tmp_path / 'state' / 'files' / (digest + '.sample')).exists()
    cape.shutdown()
    cape.server_close()
    state = sandbox.process(settings, now=1060)
    assert state['error'] and state['files'][digest]['state'] == 'waiting'
    state = sandbox.process(settings, now=1000 + 2 * 86400)
    assert state['files'][digest]['state'] == 'error' and not os.listdir(tmp_path / 'state' / 'files')


def test_refused_file(place, cape):
    tmp_path, settings = place
    odd, good = put(tmp_path, 1, b'MZ odd', 'a.odd'), put(tmp_path, 2, b'MZ good')
    state = [sandbox.process(settings, now=1000 + 60 * i) for i in range(3)][-1]
    assert state['files'][good]['state'] == 'running' and state['files'][odd]['state'] == 'error' and 'Error adding' in state['files'][odd]['note'] and not state['error']


@pytest.mark.parametrize('url, addresses, good', [
    ('https://cape.example.com', None, True), ('http://192.168.1.60:8000', ['192.168.1.60'], True), ('http://cape.example.com', ['11.1.1.1'], False), ('http://x', ['10.0.0.1', '11.1.1.1'], False),
    ('https://www.capesandbox.com', None, False), ('https://capesandbox.com/apiv2', None, False), ('ftp://x', None, False), ('', None, False)])
def test_only_an_own_server(url, addresses, good):
    assert (sandbox.problem({'url': url}, resolve=lambda *a, **k: [(0, 0, 0, '', (x, 80)) for x in addresses]) == '') == good


def test_quarantine_and_events(tmp_path):
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    file = tmp_path / 'sandbox.jsonl'
    file.write_text(json.dumps({'time': 5, 'src': '10.0.0.5', 'host': 'dl.example', 'name': 'setup.exe', 'family': 'Emotet', 'score': 9.0}) + '\nx\n')
    event, = Collector(str(tmp_path), {'policies': []}, {}, {}, sandbox_events=str(file)).sandbox()
    assert (event['layer'], event['action'], event['src'], event['detail']) == ('sandbox', 'alert', '10.0.0.5', 'setup.exe is malware (Emotet), score 9.0')
    for triggers, expected in ((['sandbox'], 1), (['av'], 0)):
        quarantine = Quarantine(str(tmp_path / str(expected)), {'enabled': True, 'triggers': triggers, 'minutes': 5}, ['10.0.0.0/8'], pfctl=None)
        assert bool(quarantine.trigger(event)) == bool(expected)


def test_settings(env, monkeypatch, cape):  # noqa: F811
    settings, _, tmp_path = env
    (tmp_path / 'config.xml').write_text(CONFIG.replace('</OPNsense>', XML % cape.url))
    monkeypatch.setattr(sandbox, 'CONFIG', str(tmp_path / 'config.xml'))
    monkeypatch.setattr(sandbox, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(htmlfilter.pwd, 'getpwnam', lambda _: type('x', (), {'pw_uid': 0}))
    htmlfilter.apply(settings())
    text = (tmp_path / 'state' / 'icapd.json').read_text()
    files = json.loads(text)['files']
    assert files['kinds'] == ['program', 'office'] and files['limit'] == 32 << 20 and 'geheim' not in text and os.stat(files['folder']).st_mode & 0o077 == 0
    # not to a public service, not even a copy
    (tmp_path / 'config.xml').write_text(CONFIG.replace('</OPNsense>', XML % 'https://capesandbox.com'))
    htmlfilter.apply(settings())
    assert json.loads((tmp_path / 'state' / 'icapd.json').read_text())['files'] == {}


def test_squid_settings():
    xml = CONFIG.replace('</OPNsense>', XML % 'x')
    alone = render(xml.replace('<enabled>1</enabled><ads>', '<enabled>0</enabled><ads>'), 'squid.conf')
    assert 'adaptation_access bergfried_files_res allow bergfried_html_src\n' in alone
    scanned = render(xml.replace('<enable>0</enable>', '<enable>1</enable>').replace('<youtube>1<', '<ips>1</ips><youtube>1<'), 'squid.conf')
    assert re.search(r'adaptation_service_chain bergfried_ips_res_chain \w+ bergfried_ips_res bergfried_files_res\n', scanned) and 'bergfried_files_res_chain' not in scanned
    assert 'files' not in render(CONFIG, 'squid.conf') and 'held' not in alone
    held = render(xml.replace('<threshold>', '<wait>program</wait><threshold>'), 'squid.conf')
    # asked first, before all other services
    assert held.index('adaptation_access bergfried_files_req allow') < held.index('adaptation_access bergfried_html_req')


@pytest.mark.parametrize('proxy', ['alone', 'chained'], indirect=True)
def test_through_squid(proxy):  # noqa: F811
    folder = proxy.folder / 'files'
    content = SPECIAL['/setup.exe'][0]
    assert proxy.get('news.example', '/setup.exe', 'document')[1] == content
    assert _wait(lambda: list(folder.glob('*.file')))
    file, = folder.glob('*.file')
    about = json.loads(file.with_suffix('.json').read_text())
    assert file.read_bytes() == content and (about['name'], about['kind'], about['host'], about['src']) == ('setup.exe', 'program', 'news.example', '127.0.0.1')
    # pages, other files and parts of a page are none of its business
    assert proxy.get('news.example', '/page')[1] == SPECIAL['/page'][0] and b'News' in proxy.get('news.example', '/')[1] and len(proxy.get('news.example', '/setup.exe', 'script')[1]) == len(content)
    assert len(proxy.get('news.example', '/large')[1]) == 20_000_000
    assert len(list(folder.iterdir())) == 2


@pytest.mark.parametrize('proxy', ['held'], indirect=True)
def test_held_back(proxy):  # noqa: F811
    """ the browser gets a page, then the file from the firewall """
    content = SPECIAL['/setup.exe'][0]
    digest, address = hashlib.sha256(content).hexdigest(), '/.bergfried-test/held/'

    def results(value):
        (proxy.folder / 'results.json').write_text(json.dumps({digest: value}))
    head, page = proxy.get('news.example', '/setup.exe', 'document', '-H', 'Accept-Language: de-DE', '-H', 'Accept: text/html')
    # not 200: what does not show the page must not save it as setup.exe
    assert ' 503 ' in head and 'Die Datei wird geprüft' in page.decode() and address + digest in page.decode() and content not in page
    # the scanner was asked before, and the sandbox gets its copy
    assert proxy.scanned and _wait(lambda: list((proxy.folder / 'files').glob('*.file')))
    assert json.loads(proxy.get('news.example', address + digest + '?state', 'empty')[1]) == {'state': 'waiting'}
    assert ' 503 ' in proxy.get('news.example', address + digest)[0]
    # programs do not wait, unless it is wanted; parts of a page never do
    assert proxy.get('news.example', '/setup.exe', 'empty')[1] == content
    results('clean')
    assert json.loads(proxy.get('news.example', address + digest + '?state', 'empty')[1]) == {'state': 'clean'}
    head, body = proxy.get('news.example', address + digest)
    assert ' 200 ' in head and body == content and 'attachment; filename="setup.exe"' in head
    assert proxy.get('news.example', '/setup.exe')[1] == content
    results('malicious')
    assert ' 403 ' in proxy.get('news.example', address + digest)[0] and b'Malware found' in proxy.get('news.example', '/setup.exe')[1]
    # the patience is not over, but there will be no result: here nothing passes then
    results('none')
    assert b'File not examined' in proxy.get('news.example', '/setup.exe')[1]
    # not from another site, and no other files
    assert ' 404 ' in proxy.get('www.shop.example', address + digest)[0]
    assert ' 404 ' in proxy.get('news.example', address + '..%2f..%2fresults.json')[0]
    # larger than what is examined: passes, complete
    assert len(proxy.get('news.example', '/large')[1]) == 20_000_000


def test_results_for_the_filter(place, cape):
    tmp_path, settings = place
    settings['wait'] = ['program']
    held = tmp_path / 'state' / 'files' / 'held'
    held.mkdir()
    digest = put(tmp_path, 1, b'MZ good')
    (held / digest).write_bytes(b'MZ good')
    sandbox.process(settings)
    assert json.loads((tmp_path / 'state' / 'sandbox_results.json').read_text()) == {} and (held / digest).exists()
    cape.tasks[0].update(status='reported', malscore=1.0)
    sandbox.process(settings)
    assert json.loads((tmp_path / 'state' / 'sandbox_results.json').read_text()) == {digest: 'clean'}
    os.utime(held / digest, (1, 1))
    sandbox.process(settings)
    assert not (held / digest).exists()
    (held / digest).write_bytes(b'MZ good')
    sandbox.process(dict(settings, enabled=False))
    assert not list(held.iterdir())


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE'), reason='PHP or OPNSENSE_CORE missing')
def test_model(tmp_path):
    tree = tmp_path / 'opnsense'
    shutil.copytree(os.path.join(os.environ['OPNSENSE_CORE'], 'src', 'opnsense', 'mvc'), tree / 'mvc')
    shutil.copytree(os.path.join(SRC, 'mvc'), tree / 'mvc', dirs_exist_ok=True)
    harness = os.path.join(CORE, '..', 'bergfried-waf', 'tests', 'model_harness.php')
    for text, wrong in ((XML % 'http://192.168.1.60:8000', []), (XML % 'https://[fd00::5]/cape', []), (XML % '', ['url']), (XML % 'https://x/?a=b', ['url'])):
        (tmp_path / 'config.xml').write_text('<opnsense><OPNsense>%s</opnsense>' % text)
        result = subprocess.run(['php', harness, str(tree), str(tmp_path), '', 'OPNsense\\BergfriedHtmlFilter\\Sandbox'], capture_output=True, text=True)
        assert json.loads(result.stdout)['stored'] == wrong, (text, result.stderr)
