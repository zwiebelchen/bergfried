"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src/opnsense/scripts/bergfried'))
from lib.events import EventStore  # noqa: E402
from lib.incidents import GAP, Incidents, risk, sign  # noqa: E402
from lib.threat import UUID_OUT  # noqa: E402

NOW = 1_800_000_000
PC, PC6, NAS = '192.168.1.10', 'fd00::10', '192.168.1.20'
DEVICES = {PC: {'mac': 'aa:bb', 'name': 'pc-lisa'}, PC6: {'mac': 'aa:bb', 'name': 'pc-lisa'}}


@pytest.fixture
def box(tmp_path):
    class Box:
        store = EventStore(str(tmp_path / 'events.db'))

        def add(self, minute, layer, action, src, dst=None, detail=None, **more):
            self.store.add([dict(more, time=NOW + minute * 60, layer=layer, action=action, src=src, dst=dst, detail=detail)])

        def run(self, minute=0):
            work = self.open(minute)
            events = work.update(self.store.db)
            self.store.add(events)
            work.close()
            return events

        def open(self, minute=0):
            return Incidents(str(tmp_path), ['192.168.1.0/24', 'fd00::/64'], ['192.168.1.1/32'], DEVICES, lambda x: DEVICES.get(x, {}).get('name', ''), NOW + minute * 60)

        def list(self, minute=0):
            work = self.open(minute)
            found = work.list()
            work.close()
            return found
    result = Box()
    yield result
    result.store.close()


def test_a_story(box):
    box.add(0, 'av', 'block', PC, 'http://evil.example/x.exe', 'Win.Trojan.Agent')
    assert box.run() == []
    assert [(x['level'], x['name']) for x in box.list()] == [('low', 'pc-lisa')]
    box.add(5, 'behavior', 'alert', PC6, 'c2.example', 'contacts c2.example every 60 seconds for 5.0 hours (300 times)', severity=3)
    box.add(6, 'sni', 'block', PC, 'botnet.example', None, policy='Threat protection: c2')
    assert box.run(6) == []
    box.add(7, 'dlp', 'alert', PC, 'paste.example', 'IBAN in list.xlsx', policy='Bank data')
    box.add(8, 'ips', 'alert', '203.0.113.9', PC, 'ET MALWARE Win32/Agent CnC Response (2030000)', severity=1)
    events = box.run(8)
    assert len(events) == 1 and events[0]['src'] == PC and events[0]['severity'] == 1 and events[0]['detail'].startswith('incident 1, risk ')
    [item] = box.list(8)
    assert item['level'] == 'high' and item['addresses'][-1] == PC and PC6 in item['addresses']
    assert [x['kind'] for x in item['kinds']] == ['malware', 'beacon', 'control', 'data', 'infected']
    # reported once
    box.add(9, 'endpoint', 'alert', PC, None, 'pc-lisa: rootkit')
    assert box.run(9) == []


def test_everyday_life_is_no_incident(box):
    for i in range(50):
        box.add(i, 'waf', 'block', '198.51.100.%d' % i, 'shop.example', 'SQL injection')
        box.add(i, 'ips', 'block', '198.51.100.%d' % i, NAS, 'ET EXPLOIT something (2020000)', severity=1)
        box.add(i, 'ips', 'alert', '198.51.100.%d' % i, '192.168.1.1', 'ET SCAN (2020001)', severity=1)
        box.add(i, 'dns', 'block', PC, 'ads.example', None, policy='Ads')
        box.add(i, 'ips', 'alert', PC, '1.1.1.1', 'ET INFO something (2020002)', severity=3)
        box.add(i, 'device', 'alert', PC, None, 'new device')
    assert box.run(50) == [] and box.list(50) == []


def test_repeats_and_blocks():
    def event(**more):
        return dict({'layer': 'ips', 'action': 'alert', 'src': PC, 'dst': '1.1.1.1', 'detail': 'ET MALWARE x (5)', 'policy': None, 'policy_uuid': None, 'severity': 1}, **more)
    local = lambda x: str(x).startswith('192.168.')  # noqa: E731
    assert sign(event(), local)[2] > sign(event(action='block'), local)[2]
    assert sign(event(layer='pf', policy_uuid=UUID_OUT, action='block'), local)[1] == 'control'
    assert sign(event(src='203.0.113.1', dst=NAS, detail='ET EXPLOIT (7) - this device has this hole: CVE-2021-1'), local)[:3] == (NAS, 'attacked', 60)
    # a click on a bad address that was blocked is only a hint, a wish of the administrator not even that
    assert sign(event(layer='url', action='block', policy='Threat protection: botnet and malware'), local)[1:3] == ('link', 20)
    assert sign(event(layer='url', action='block', policy='Apprentices'), local) is None
    # the longer somebody stays on a fake page, the worse
    fake = [sign(event(layer='url', action=a, policy='Fake sign-in pages', detail=d), local) for a, d in (('block', 'fake page of X? title'), ('alert', 'fake page of X? title'), ('alert', 'opened anyway: x'), ('alert', 'data sent: x'))]
    assert [x[1:3] for x in fake] == [('phishing', 15), ('phishing', 25), ('phishing', 40), ('phishing', 60)]
    # a thousand blocked contacts to one server stay below a serious incident of their own
    assert risk({'control': {'weight': 35, 'count': 1}}) == 35
    assert risk({'control': {'weight': 35, 'count': 1000}}) < 75
    assert risk({'a': {'weight': 35, 'count': 1}, 'b': {'weight': 45, 'count': 1}, 'c': {'weight': 25, 'count': 1}}) == 73


def test_false_alarm(box):
    box.add(0, 'behavior', 'alert', PC, 'heating.example', 'contacts heating.example every 60 seconds')
    box.run()
    work = box.open()
    assert work.close_incident(1, 'false', 'heating control') and not work.close_incident(9, 'solved')
    work.close()
    box.add(10, 'behavior', 'alert', PC, 'heating.example', 'contacts heating.example every 60 seconds')
    box.run(10)
    assert [(x['status'], x['note']) for x in box.list(10)] == [('false', 'heating control')]
    # another server counts
    box.add(11, 'behavior', 'alert', PC, 'other.example', 'contacts other.example every 60 seconds')
    box.run(11)
    assert [x['status'] for x in box.list(11)] == ['open', 'false']
    # opened again: counts again
    work = box.open(12)
    work.close_incident(1, 'open')
    assert work.db.execute('SELECT COUNT(*) FROM ignored').fetchone()[0] == 0
    work.close()


def test_a_day_later_is_another_one(box):
    box.add(0, 'av', 'block', PC, None, 'Eicar')
    box.add(GAP / 60 + 10, 'av', 'block', PC, None, 'Eicar')
    box.run()
    box.run(GAP / 60 + 10)
    box.add(3 * GAP / 60, 'av', 'block', PC, None, 'Eicar')
    box.add(5 * GAP / 60, 'av', 'block', PC, None, 'Eicar')
    box.run(5 * GAP / 60)
    assert [x['risk'] for x in box.list(5 * GAP / 60)] == [20] * 4
    assert [len(x['timeline']) for x in box.list(5 * GAP / 60)] == [1] * 4


def test_quarantine_and_long_stories(box):
    box.add(0, 'sandbox', 'alert', NAS, 'x.example', 'a.exe is malware, score 9')
    box.add(1, 'quarantine', 'quarantine', NAS, None, 'a.exe is malware, score 9')
    box.add(1, 'quarantine', 'quarantine', '192.168.1.99', None, 'something else')
    for i in range(500):
        box.add(2 + i / 60, 'av', 'block', NAS, None, 'Virus %d' % i)
    box.run(20)
    [item] = box.list(20)
    assert [x['kind'] for x in item['timeline'][:2]] == ['malware', 'quarantine'] and len(item['timeline']) == 200
    assert item['timeline'][-1]['detail'] == 'Virus 499' and item['kinds'][0]['count'] == 501
    for _ in range(3):
        box.add(21, 'av', 'block', NAS, None, 'Same')
    box.run(21)
    assert box.list(21)[0]['timeline'][-1]['count'] == 3


CONFIG = """
<opnsense><system><hostname>fw</hostname></system>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<OPNsense><monit><general><mailserver>mail.example.com</mailserver><port>25</port></general></monit><Bergfried>
  <general><enabled>1</enabled></general>
  <quarantine><enabled>1</enabled><interfaces>lan</interfaces><triggers>incident</triggers></quarantine>
  <mail><recipients>a@example.com</recipients><sender>b@example.com</sender><language>de</language></mail>
</Bergfried></OPNsense></opnsense>
"""


def test_every_minute(tmp_path, monkeypatch, capsys):
    """ the real program: a serious incident isolates the device, one mail goes out, the page has it """
    import json
    import time

    import bergfried
    from lib import mail
    from lib.config import load_policy
    from test_events import render
    policy = load_policy(render(tmp_path, CONFIG))
    if not policy['mail']['server']['hosts']:
        policy['mail']['server']['hosts'] = ['mail.example.com']
    sent = []
    for name, value in {'STATE_DIR': str(tmp_path), 'EVENTS_DB': str(tmp_path / 'events.db'), 'load_policy': lambda x: policy, 'check_health': lambda p: [],
                        'count_volume': lambda p: []}.items():
        monkeypatch.setattr(bergfried, name, value)
    monkeypatch.setattr(mail, 'send', lambda settings, letter: sent.append(letter))
    monkeypatch.setattr(bergfried.Quarantine, 'apply', lambda self, new: None)
    empty = dict.fromkeys(('policy_uuid', 'policy', 'user', 'dst', 'dport', 'proto', 'severity'))
    found = [dict(empty, time=time.time(), src=PC, action='alert', layer=x, detail=y) for x, y in (('sandbox', 'a.exe is malware'), ('endpoint', 'pc: rootkit'))]
    monkeypatch.setattr(bergfried.Collector, 'collect', lambda self, include_pass=False: list(found))
    events = bergfried.collect(policy, write_syslog=False)
    assert [(x['layer'], x['action']) for x in events[-2:]] == [('incident', 'alert'), ('quarantine', 'quarantine')]
    found.clear()
    bergfried.collect(policy, write_syslog=False)
    assert len(sent) == 1 and 'Ernster Vorfall' in sent[0]['Subject'] and PC in sent[0].get_body(('plain',)).get_content()

    def call(*args):
        capsys.readouterr()
        assert bergfried.main(['bergfried.py'] + list(args)) == 0
        return json.loads(capsys.readouterr().out)
    assert list(call('quarantine')) == [PC]
    [item] = call('incidents')['rows']
    assert item['level'] == 'high' and [x['kind'] for x in item['timeline']] == ['malware', 'endpoint', 'quarantine']
    assert call('incidents', 'close', '1', 'solved', 'new disk')['status'] == 'ok'
    assert [(x['status'], x['note']) for x in call('incidents')['rows']] == [('solved', 'new disk')]
    policy['incidents']['enabled'] = False
    assert bergfried.find_incidents(policy) == []
