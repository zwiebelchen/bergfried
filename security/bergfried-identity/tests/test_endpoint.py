"""
State of the computers from Wazuh: 4.x and 5.x, with stand-ins that answer like the server API and the indexer
"""
import base64
import http.server
import importlib.util
import json
import os
import ssl
import subprocess
import threading

import pytest

from test_identity import cli  # noqa: F401
from lib import wazuh
from lib.choices import collect as choices  # noqa: F401
from lib.events import Collector
from lib.quarantine import Quarantine
from lib.sources.device import Source

spec = importlib.util.spec_from_file_location('endpoint_script', os.path.join(os.path.dirname(cli.__file__), 'endpoint.py'))
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)
NOW = 1.8e9
SETTINGS = {'enabled': True, 'url': '', 'user': 'reader', 'password': 'geheim', 'verify': True, 'indexer': '', 'indexer_user': 'r', 'indexer_password': 'x', 'level': 12, 'hours': 24, 'holes': 3, 'score': 40, 'silent': 60}


def agent(number, name, address, status='active', last='2027-01-15T07:59:00+00:00'):
    return {'id': number, 'name': name, 'ip': address, 'status': status, 'lastKeepAlive': last, 'os': {'name': 'Microsoft Windows 11 Pro', 'version': '10.0.26100'}}


class Wazuh:
    """ both services, over real HTTPS """
    def __init__(self, folder, version=4):
        self.agents = [agent('000', 'wazuh', '127.0.0.1'), agent('001', 'pc1', '192.168.1.11'), agent('002', 'pc2', '192.168.1.12'), agent('003', 'pc3', '192.168.1.13'),
                       agent('004', 'old', '192.168.1.14', 'disconnected', '2027-01-10T08:00:00Z')]
        self.version, self.alerts, self.holes, self.scores, self.asked = version, {}, {}, {'001': [71, 80], '002': [30]}, []
        self.auth = True
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'k.pem', '-out', 'c.pem', '-days', '2', '-subj', '/CN=x'], cwd=folder, check=True, capture_output=True)
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, data, code=200):
                text = json.dumps(data).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(text)))
                self.end_headers()
                self.wfile.write(text)

            def do_GET(self):
                self.do_POST()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
                self.reply(*outer.answer(self.path, body, self.headers['Authorization']))
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / 'c.pem', folder / 'k.pem')
        self.http.socket = context.wrap_socket(self.http.socket, server_side=True)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = 'https://127.0.0.1:%d' % self.http.server_address[1]

    def answer(self, path, body, auth):
        self.asked.append(path)
        basic = 'Basic ' + base64.b64encode(b'reader:geheim').decode()
        if path == '/security/user/authenticate':
            return ({'data': {'token': 'jwt'}}, 200) if auth == basic and self.auth else ({'title': 'Unauthorized'}, 401)
        if '_search' in path:
            return self.search(path.split('/')[1], json.loads(body)), 200
        if auth != 'Bearer jwt':
            return {}, 401
        if path.startswith('/agents'):
            offset = int(path.split('offset=')[1].split('&')[0])
            return {'data': {'affected_items': self.agents[offset:offset + 3], 'total_affected_items': len(self.agents)}}, 200
        if path.startswith('/sca/'):
            if self.version == 5:
                return {'title': 'Not Found'}, 404
            return {'data': {'affected_items': [{'score': x} for x in self.scores.get(path[5:], [])]}}, 200
        return {}, 404

    def search(self, index, query):
        found = self.alerts if index == ('wazuh-alerts-*' if self.version == 4 else 'wazuh-findings-*') else self.holes if index.startswith('wazuh-states-vuln') else None
        if found is None:
            return {'_shards': {'total': 0}, 'hits': {}}
        text = json.dumps(query)
        assert ('"rule.level": {"gte": 12}' in text or index != 'wazuh-alerts-*') and ('"wazuh.rule.level": ["critical"]' in text or index != 'wazuh-findings-*')
        field = query['aggs']['agents']['terms']['field']
        if field != ('agent.id' if self.version == 4 else 'wazuh.agent.id'):
            return {'_shards': {'total': 1}, 'aggregations': {'agents': {'buckets': []}}}
        source = {'rule': {'description': 'Mimikatz found'}} if self.version == 4 else {'wazuh': {'rule': {'title': 'Mimikatz found'}}}
        return {'_shards': {'total': 1}, 'aggregations': {'agents': {'buckets': [{'key': k, 'doc_count': v, 'top': {'hits': {'hits': [{'_source': source}]}}} for k, v in found.items()]}}}


@pytest.fixture(params=[4, 5])
def world(request, tmp_path, monkeypatch):
    monkeypatch.setattr(script, 'STATE_DIR', str(tmp_path))
    server, applied = Wazuh(tmp_path, request.param), []

    def run(now=NOW, follow=True, **more):
        settings = dict(SETTINGS, url=server.url, indexer=server.url, verify=False, **more)
        return script.run(settings, now=now, apply=lambda: applied.append(1), follow=lambda: follow)
    yield server, run, applied, tmp_path
    server.http.shutdown()


def test_states(world):
    server, run, applied, tmp_path = world
    server.alerts, server.holes = {'003': 2}, {'002': 5}
    data = run()
    assert not data['error'] and data['states'] == {'192.168.1.11': 'healthy', '192.168.1.12': 'attention', '192.168.1.13': 'compromised', '192.168.1.14': 'missing'}
    reasons = {x['name']: x['reasons'] for x in data['computers'].values()}
    assert reasons['pc3'] == ['2 severe alerts within 24 hours: Mimikatz found'] and '5 critical holes are open' in reasons['pc2'] and 'has not answered since 2027-01-10' in reasons['old'][0]
    # Wazuh 5 has no such number, that is said and does not count as healthy or not
    assert (reasons['pc2'][-1] == 'safety of the settings: 30 of 100') == (server.version == 4) and bool(data['notes']) == (server.version == 5)
    assert applied == [1] and 'geheim' not in (tmp_path / 'endpoint.json').read_text()
    # nothing has changed: no new rules
    run(NOW + 300)
    assert applied == [1]
    # one event for the attack, and the computer can go to the quarantine
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    events = [x for x in Collector(str(tmp_path), {'policies': [], 'security': []}, {}, filter_log='/x', eve_log='/x').collect() if x['layer'] == 'endpoint']
    assert [(x['src'], x['detail']) for x in events] == [('192.168.1.13', 'pc3: 2 severe alerts within 24 hours: Mimikatz found')]
    assert Quarantine(str(tmp_path), {'triggers': ['endpoint']}).trigger(events[0])[0] == '192.168.1.13' and Quarantine(str(tmp_path), {'triggers': ['ips']}).trigger(events[0]) is None
    server.alerts = {}
    assert run(NOW + 600)['states']['192.168.1.13'] == 'healthy' and applied == [1, 1]


def test_policies(world):
    """ device:*compromised ... in a policy """
    server, run, _, tmp_path = world

    def resolve(name):
        return Source(str(tmp_path)).resolve(['device:*' + name])
    assert 'set up Wazuh' in resolve('healthy')[1][0]
    device = {'name': '', 'last': 1, 'type': 'computer'}
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {'00:00:00:00:00:01': dict(device, addresses=['192.168.1.11', 'fd00::11']), '00:00:00:00:00:02': dict(device, addresses=['192.168.1.99']),
                                                                  '00:00:00:00:00:03': dict(device, addresses=['192.168.1.98'], type='printer')}}))
    run()
    assert resolve('healthy') == ({'192.168.1.11', 'fd00::11', '192.168.1.13', '192.168.1.12'} if server.version == 5 else {'192.168.1.11', 'fd00::11', '192.168.1.13'}, [])
    assert resolve('missing')[0] == {'192.168.1.14'} and resolve('unmanaged')[0] == {'192.168.1.99'} and resolve('compromised')[0] == set()


def test_wazuh_does_not_answer(world):
    server, run, applied, _ = world
    run()
    server.auth = False
    data = run(NOW + 300)
    assert data['error'] == 'the server refuses the user or the password' and len(data['states']) == 4
    # a state from yesterday proves nothing
    assert run(NOW + 90000)['states'] == {} and applied == [1, 1]
    assert script.run(dict(SETTINGS, enabled=False), apply=lambda: applied.append(1), follow=lambda: True) == {} and not os.path.exists(script.path('endpoint.json'))


def test_same_address_twice(world):
    server, run, _, _ = world
    server.agents.append(agent('005', 'reinstalled', '192.168.1.14'))
    assert run()['states']['192.168.1.14'] == 'healthy'


def test_only_with_a_certificate_and_https(world, tmp_path):
    server, _, _, _ = world
    with pytest.raises(wazuh.WazuhError, match='certificate is not trusted'):
        wazuh.Server(server.url, 'reader', 'geheim').get('/agents')
    assert not server.asked
    assert wazuh.problem('http://wazuh.example.com:55000') and wazuh.problem('https://127.0.0.1:1') == ''
