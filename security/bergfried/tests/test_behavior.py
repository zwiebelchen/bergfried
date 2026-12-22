""" suspicious behaviour in the DNS log, reports by mail """
import json
import os
import random
import socket
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib import behavior, mail  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.events import EventStore  # noqa: E402
from test_compiler import render  # noqa: E402

NOW = 1_800_000_000
CONFIG = """
<opnsense><system><hostname>fw</hostname><domain>example.com</domain></system><OPNsense>
<monit><general><enabled>0</enabled><mailserver>127.0.0.1</mailserver><port>%s</port><ssl>0</ssl><sslverify>1</sslverify></general></monit>
<Bergfried><general><enabled>1</enabled><allowlist>quiet.example</allowlist></general>
<behavior><enabled>1</enabled><ignore>heating.example</ignore></behavior>
<mail><enabled>1</enabled><failures>1</failures><interval>%s</interval><recipients>admin@example.com,boss@example.com</recipients>
<sender>fw@example.com</sender><language>%s</language></mail></Bergfried></OPNsense></opnsense>
"""


def policy_of(tmp_path, port=25, interval='daily', language='de'):
    return load_policy(render(tmp_path, CONFIG % (port, interval, language)))


@pytest.mark.parametrize('name,domain', [('a.b.example.com.', 'example.com'), ('x.example.co.uk', 'example.co.uk'), ('example.de', 'example.de')])
def test_registered(name, domain):
    assert behavior.registered(name) == domain


def test_even_intervals():
    assert behavior.even([NOW + x * 600 + random.Random(x).randint(-30, 30) for x in range(60)])[1] == 60
    # twice as many entries, for IPv4 and IPv6
    assert behavior.even([NOW + x * 600 + y for x in range(60) for y in (0, 1)])[1] == 60
    # somebody at work, too few, too short
    chance = random.Random(1)
    assert behavior.even(sorted(NOW + chance.randint(0, 40000) for _ in range(80))) is None
    assert behavior.even([NOW + x * 3600 for x in range(8)]) is None
    assert behavior.even([NOW + x * 60 for x in range(60)]) is None


def test_findings(tmp_path):
    duckdb = pytest.importorskip('duckdb')
    file = str(tmp_path / 'unbound.duckdb')
    con = duckdb.connect(file)
    con.execute('CREATE TABLE query (time INTEGER, client VARCHAR, domain VARCHAR, action INTEGER, blocklist VARCHAR, rcode INTEGER)')
    chance = random.Random(2)
    rows = []

    def ask(client, domain, when, rcode=0, action=0):
        rows.append((int(when), client, domain, action, None, rcode))
    for x in range(100):
        ask('10.0.0.5', 'c2.evil.example.', NOW - 80000 + x * 600 + chance.randint(-20, 20))
        for name in ('time.windows.com.', 'api.heating.example.', 'a.quiet.example.', 'nas.fritz.box.'):
            ask('10.0.0.5', name, NOW - 80000 + x * 600)
        for client in range(1, 7):
            ask('10.0.0.%d' % client, 'news.example.', NOW - 80000 + x * 600)
        ask('10.0.0.5', 'blocked.example.', NOW - 80000 + x * 600, action=1)
        ask('10.0.0.9', 'www.shop.example.', NOW - chance.randint(0, 80000))
    for x in range(150):
        ask('10.0.0.6', '%040x.t.tunnel.example.' % chance.getrandbits(160), NOW - x * 20)
        ask('10.0.0.6', '%040x.avc.sophosxl.net.' % chance.getrandbits(160), NOW - x * 20)
        ask('10.0.0.7', 'img%d.cdn.example.' % x, NOW - x * 20)
    for x in range(60):
        ask('10.0.0.8', '%015x.example%d.' % (chance.getrandbits(60), x), NOW - x * 30, rcode=3)
    con.executemany('INSERT INTO query VALUES (?, ?, ?, ?, ?, ?)', rows)
    con.close()
    policy = policy_of(tmp_path)
    events = behavior.check(policy, str(tmp_path), {'10.0.0.5': {'user': 'max'}}, file, NOW)
    found = {x['src']: x for x in events}
    assert sorted(found) == ['10.0.0.5', '10.0.0.6', '10.0.0.8'] and len(events) == 3, events
    assert found['10.0.0.5']['dst'] == 'c2.evil.example' and 'every 10 minutes' in found['10.0.0.5']['detail']
    assert found['10.0.0.5']['user'] == 'max' and found['10.0.0.6']['dst'] == 'tunnel.example' and '60 domains' in found['10.0.0.8']['detail']
    # once is enough
    assert behavior.check(policy, str(tmp_path), {}, file, NOW + 3600) == []
    policy['dns_forwarders'] = ['10.0.0.5', '10.0.0.6', '10.0.0.8']
    os.remove(tmp_path / 'behavior.json')
    assert behavior.check(policy, str(tmp_path), {}, file, NOW) == []
    policy['behavior']['enabled'] = False
    assert behavior.check(policy, str(tmp_path), {}, file, NOW) == []


class Server(threading.Thread):
    """ a mail server that keeps what it gets """
    def __init__(self):
        super().__init__(daemon=True)
        self.socket = socket.create_server(('127.0.0.1', 0))
        self.port, self.mails, self.commands = self.socket.getsockname()[1], [], []
        self.start()

    def run(self):
        while True:
            client = self.socket.accept()[0]
            with client, client.makefile('rwb') as handle:
                def say(text):
                    handle.write(text + b'\r\n')
                    handle.flush()
                say(b'220 test')
                for line in handle:
                    self.commands.append(line.strip())
                    if line.upper().startswith(b'DATA'):
                        say(b'354 go')
                        text = b''
                        while not text.endswith(b'\r\n.\r\n'):
                            text += handle.readline()
                        self.mails.append(text)
                    if line.upper().startswith(b'QUIT'):
                        say(b'221 bye')
                        break
                    say(b'250 ok')


@pytest.mark.parametrize('language,words', [('de', ['Bergfried-Bericht fw.example.com', 'ARBEITET NICHT', 'Auffälliges Verhalten', 'gesperrt']),
                                            ('en', ['Bergfried report fw.example.com', 'DOES NOT WORK', 'Suspicious behaviour', 'blocked'])])
def test_report(tmp_path, language, words):
    import email
    import email.policy
    server = Server()
    settings = policy_of(tmp_path, server.port, language=language)
    store = EventStore(str(tmp_path / 'events.db'))
    store.add([{'time': NOW - 100, 'layer': 'ips', 'action': 'block', 'src': '10.0.0.5', 'detail': 'ET MALWARE <b>x</b>', 'severity': 1},
               {'time': NOW - 90, 'layer': 'behavior', 'action': 'alert', 'src': '10.0.0.5', 'detail': 'contacts c2.evil.example', 'severity': 3}])
    health = {'checks': {'Malware scan': {'failed': True, 'detail': 'not found'}, 'TLS inspection': {'failed': False, 'detail': '1 network'}}}
    letter = mail.report(settings['mail'], store, health, ['10.0.0.5'], {'available': True, 'totals': {'queries': 9, 'blocked': 2, 'clients': 1}},
                         settings['hostname'], NOW)
    mail.send(settings['mail'], letter)
    store.close()
    received = email.message_from_bytes(server.mails[0], policy=email.policy.default)
    plain, rich = received.get_body(('plain',)).get_content(), received.get_body(('html',)).get_content()
    for word in words:
        assert word in received['Subject'] + plain, word
    assert 'c2.evil.example' in rich and '&lt;b&gt;x' in rich and '<b>x' not in rich
    assert sum(x.upper().startswith(b'RCPT') for x in server.commands) == 2


def test_when_and_failures(tmp_path):
    settings = policy_of(tmp_path)['mail']
    monday, tuesday = 1_800_000_000 - 1_800_000_000 % 86400, None
    while mail.time.localtime(monday).tm_wday:
        monday += 86400
    tuesday = monday + 86400
    assert mail.due(settings, monday) and mail.due(settings, tuesday)
    weekly = dict(settings, interval='weekly')
    assert mail.due(weekly, monday) and not mail.due(weekly, tuesday) and not mail.due(dict(settings, enabled=False), monday)
    event = {'time': NOW, 'layer': 'health', 'action': 'alert', 'detail': 'Malware scan: broken'}
    assert 'ausgefallen (fw)' in mail.failures(settings, [event], 'fw')['Subject']
    assert 'wieder' in mail.failures(settings, [dict(event, action='release')], 'fw')['Subject']
    assert mail.failures(settings, [dict(event, layer='pf')], 'fw') is None
    assert mail.failures(dict(settings, failures=False), [event], 'fw') is None
    assert mail.problem(dict(settings, recipients=[])) and not mail.problem(settings)
    json.dumps(settings)
