"""
Tests for os-bergfried-misp with a small stand-in for the REST API of MISP.
With clamscan installed ClamAV checks the generated signatures.
"""
import hashlib
import http.server
import json
import os
import shutil
import stat
import subprocess
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'src', 'opnsense')
CORE = os.path.join(HERE, '..', '..', 'bergfried')
sys.path.insert(0, os.path.join(CORE, 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(CORE, 'tests'))

import lib.providers  # noqa: E402
lib.providers.__path__.append(os.path.join(SRC, 'scripts', 'bergfried', 'lib', 'providers'))

from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.providers import misp  # noqa: E402
from test_compiler import render  # noqa: E402

FILE = b'harmless test file, declared malware by the test'
ATTRIBUTES = [
    {'type': 'ip-dst', 'value': '9.9.9.77', 'event_id': '1'},
    {'type': 'ip-dst|port', 'value': '9.9.9.78|443', 'event_id': '1'},
    {'type': 'ip-src', 'value': '9.9.8.0/24', 'event_id': '1'},
    {'type': 'ip-dst', 'value': '192.168.1.1', 'event_id': '1'},       # private
    {'type': 'ip-dst', 'value': '8.0.0.0/8', 'event_id': '1'},         # far too large
    {'type': 'ip-dst', 'value': 'nonsense', 'event_id': '1'},
    {'type': 'domain', 'value': 'Evil.example.', 'event_id': '2'},
    {'type': 'hostname', 'value': 'c2.shared-host.example', 'event_id': '2'},
    {'type': 'domain|ip', 'value': 'both.example|9.9.9.79', 'event_id': '2'},
    {'type': 'domain', 'value': 'bad"; drop any', 'event_id': '2'},
    {'type': 'filename|sha256', 'value': 'a.exe|' + hashlib.sha256(FILE).hexdigest().upper(), 'event_id': '42'},
    {'type': 'md5', 'value': hashlib.md5(b'other').hexdigest(), 'event_id': '43'},
    {'type': 'sha1', 'value': 'zz', 'event_id': '44'},
]


class Misp(http.server.BaseHTTPRequestHandler):
    requests = []
    mode = 'ok'

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        Misp.requests.append((self.path, self.headers.get('Authorization'), body))
        status, answer = 200, b''
        if Misp.mode == 'redirect':
            self.send_response(302)
            self.send_header('Location', 'http://127.0.0.1:1/steal')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if self.headers.get('Authorization') != 'key123':
            status = 403
        elif Misp.mode == 'html':
            answer = b'<html>login</html>'
        else:
            start = (body['page'] - 1) * body['limit']
            found = [x for x in ATTRIBUTES if x['type'] in body['type']][start:start + body['limit']]
            answer = json.dumps({'response': {'Attribute': found}}).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


@pytest.fixture
def server(tmp_path, monkeypatch):
    httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Misp)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    Misp.requests.clear()
    Misp.mode = 'ok'
    (tmp_path / 'clamav').mkdir()
    monkeypatch.setattr(misp, 'CLAMAV_DIR', str(tmp_path / 'clamav'))
    monkeypatch.setattr(misp, 'PAGE', 4)
    for name in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY'):
        monkeypatch.delenv(name, raising=False)
    yield 'http://127.0.0.1:%d' % httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def config(url, extra='', key='key123'):
    return """
<opnsense><OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <threat><enabled>1</enabled><inbound_interfaces>wan</inbound_interfaces><outbound_interfaces>lan</outbound_interfaces>
    <lists></lists></threat>
</Bergfried>
<BergfriedMisp><enabled>1</enabled><url>%s/</url><api_key>%s</api_key><verify>1</verify><types>ip,domain,hash</types>
  <days>14</days><hours>1</hours>%s</BergfriedMisp></OPNsense></opnsense>""" % (url, key, extra)


def compile_xml(tmp_path, xml):
    return compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))[0]


def test_threat_protection_uses_misp(tmp_path, server):
    status = compile_xml(tmp_path, config(server, '<tags>tlp:white,!old</tags>'))
    assert all(x['warnings'] == [] or 'nothing' not in str(x['warnings']) for x in status['policies'].values())
    path, key, body = Misp.requests[0]
    assert path == '/attributes/restSearch' and key == 'key123'
    assert body['to_ids'] == 1 and body['enforceWarninglist'] == 1 and body['last'] == '14d'
    assert body['tags'] == {'OR': ['tlp:white'], 'NOT': ['old']}
    assert [x[2]['page'] for x in Misp.requests] == [1, 2, 3, 4]
    rules = {x['uuid']: x for x in json.loads((tmp_path / 'state' / 'pf_rules.json').read_text())['rules']}
    assert set(rules) == {'bergfried-threat-in', 'bergfried-threat-out'}
    for rule in rules.values():
        assert open(rule['file']).read().split() == ['9.9.8.0/24', '9.9.9.77/32', '9.9.9.78/32', '9.9.9.79/32']
    domains = json.loads((tmp_path / 'state' / 'dns_policies.json').read_text())['policies'][0]['domain_files'][0]
    assert open(domains['path']).read().split() == ['*.both.example', '*.evil.example', 'c2.shared-host.example']
    # not asked again within the hour
    count = len(Misp.requests)
    compile_xml(tmp_path, config(server))
    assert len(Misp.requests) == count


@pytest.mark.skipif(shutil.which('clamscan') is None, reason='clamscan not installed')
def test_clamav_finds_hashes(tmp_path, server):
    compile_xml(tmp_path, config(server))
    sample = tmp_path / 'sample'
    sample.write_bytes(FILE)
    result = subprocess.run(['clamscan', '-d', str(tmp_path / 'clamav'), str(sample)], capture_output=True, text=True)
    assert result.returncode == 1 and 'MISP.Event-42' in result.stdout, result.stdout + result.stderr
    sample.write_bytes(FILE + b'!')
    assert subprocess.run(['clamscan', '-d', str(tmp_path / 'clamav'), str(sample)], capture_output=True).returncode == 0


def test_errors_keep_the_last_answer(tmp_path, server):
    compile_xml(tmp_path, config(server))
    for mode, key, text in (('html', 'key123', 'not JSON'), ('redirect', 'key123', 'HTTP 302'), ('ok', 'wrong', 'API key')):
        Misp.mode = mode
        provider = misp.Provider(load_policy(render(tmp_path, config(server, key=key))), str(tmp_path / 'state'))
        assert not provider.refresh(force=True)
        assert text in provider.meta()['error']
        assert '9.9.9.77/32' in provider.resolve('ip').networks
    assert 'key123' not in (tmp_path / 'state' / 'lists' / 'misp' / 'misp.json').read_text()


def test_switched_off(tmp_path, server):
    compile_xml(tmp_path, config(server))
    assert (tmp_path / 'clamav' / 'bergfried-misp.hsb').exists()
    off = config(server).replace('<BergfriedMisp><enabled>1', '<BergfriedMisp><enabled>0')
    provider = misp.Provider(load_policy(render(tmp_path, off)), str(tmp_path / 'state'))
    assert provider.update()
    assert not (tmp_path / 'clamav' / 'bergfried-misp.hsb').exists()
    status = compile_xml(tmp_path, off)
    assert not any(x['layers'] or 'misp' in str(x['warnings']) for x in status['policies'].values())


def test_settings_file_is_private():
    """ policy.json holds the API key """
    targets = open(os.path.join(CORE, 'src', 'opnsense', 'service', 'templates', 'OPNsense', 'Bergfried', '+TARGETS')).read()
    assert targets.strip().split(':')[3] == '600'
