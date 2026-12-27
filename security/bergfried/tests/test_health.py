""" the watchdog: does each protection really work? """
import json
import os
import socket
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib import icap  # noqa: E402
from lib.health import Health  # noqa: E402
from lib.selftest import SelfTest  # noqa: E402

POLICY = {'enabled': False, 'extensions': {}}
RULE = 'rdr pass on lan inet proto tcp from <bergfried_tls_src> to any port = https -> 127.0.0.1 port 3129\n  [ Packets: 7 ]\n'


class Firewall:
    """ answers of the commands and what the watchdog asked configd for """
    def __init__(self, tmp_path, policy=POLICY):
        self.dir, self.policy, self.calls, self.now = tmp_path, policy, [], 1_800_000_000
        self.squid = self.icapd = self.suricata = True
        self.boot = 1_700_000_000
        self.stats = {'hide_rules': 5, 'block_rules': 5, 'inspection': {'watching': True}}

    def run(self, args):
        if 'kern.boottime' in args:
            return '{ sec = %d, usec = 0 } Tue' % self.boot
        if '-vsn' in args:
            return RULE
        if 'sockstat' in args[0]:
            return 'squid squid 1 tcp4 *:3129' if self.squid else ''
        if 'squid' in args:
            return '1' if self.squid else ''
        if 'bergfried-icapd' in args:
            return '1' if self.icapd else ''
        return '1' if self.suricata else ''

    def minute(self):
        (self.dir / 'html' / 'stats').mkdir(parents=True, exist_ok=True)
        (self.dir / 'html' / 'stats' / 'stats.json').write_text(json.dumps(dict(self.stats, updated=self.now)))
        self.now += 60

        def selftest(*args, **kwargs):
            return SelfTest(*args, icapd=__file__, html_state=str(self.dir / 'html'), **kwargs)
        health = Health(self.policy, str(self.dir), lambda *x: self.calls.append(' '.join(x)), self.run, self.now, selftest, config=str(self.dir / 'none.xml'))
        events = [(x['action'], x['detail']) for x in health.check()]
        self.state = json.loads((self.dir / 'health.json').read_text())
        return events


def tls(tmp_path, fail_open=False, **status):
    (tmp_path / 'tls_status.json').write_text(json.dumps(dict({'enabled': True, 'active': True, 'sources': 1}, **status)))
    (tmp_path / 'tls_rules.json').write_text(json.dumps({'active': True, 'https_port': '3129', 'fail_open': fail_open}))


@pytest.mark.parametrize('fail_open', [False, True])
def test_dead_proxy(tmp_path, fail_open):
    firewall = Firewall(tmp_path)
    tls(tmp_path, fail_open)
    marker = tmp_path / 'tls_bypass'
    assert firewall.minute() == [] and not firewall.state['checks']['TLS inspection']['failed']
    firewall.squid = False
    # once may be a restart
    assert firewall.minute() == [] and not marker.exists()
    assert firewall.minute() == [('alert', 'TLS inspection: Squid is not running')]
    assert marker.exists() == firewall.state['bypassed'] == fail_open
    assert firewall.calls == (['filter reload'] if fail_open else [])
    assert firewall.minute() == [] and len(firewall.calls) == fail_open
    firewall.squid = True
    assert firewall.minute() == [('release', 'TLS inspection: works again after 3 minutes')]
    assert not marker.exists() and len(firewall.calls) == 2 * fail_open
    # another choice while it is dead
    if fail_open:
        firewall.squid = False
        firewall.minute(), firewall.minute()
        tls(tmp_path, False)
        firewall.minute()
        assert not marker.exists() and firewall.calls[-1] == 'filter reload'


def test_runs_without_working(tmp_path):
    policy = {'enabled': False, 'extensions': {'BergfriedHtmlFilter': {'enabled': '1', 'ips': '1'}}}
    firewall = Firewall(tmp_path, policy)
    tls(tmp_path)
    (tmp_path / 'inspection').mkdir()
    (tmp_path / 'inspection' / 'state.json').write_text('{"rules": 12576}')
    firewall.minute()
    (tmp_path / 'html' / 'icapd.json').write_text('{"lists": [{"path": "x"}]}')
    assert firewall.minute() == []
    assert '12576 rules, the test request was found' == firewall.state['checks']['Intrusion prevention in decrypted traffic']['detail']
    firewall.stats = {'hide_rules': 0, 'block_rules': 0, 'inspection': {'watching': False}}
    firewall.minute()
    events = firewall.minute()
    assert [x[1].split(':')[0] for x in events] == ['HTML filter', 'Intrusion prevention in decrypted traffic']
    assert 'without rules' in events[0][1] and 'does not report the test request' in events[1][1]
    # started again at once, then every ten minutes
    assert firewall.calls == ['bergfried_htmlfilter start', 'bergfried_htmlfilter repair']
    for _ in range(10):
        assert firewall.minute() == []
    assert len(firewall.calls) == 4


def test_logger_of_unbound(tmp_path, monkeypatch):
    (tmp_path / 'dns_policies.json').write_text('{"policies": [{"id": "x"}]}')
    (tmp_path / 'stats').write_text('')
    calls, alive = [], []
    health = Health(dict(POLICY, enabled=True), str(tmp_path), lambda *x: calls.append(' '.join(x)), now=1_800_000_000, runner=lambda args: '1' if '-x' in args or alive else '')

    def results():
        test = SelfTest(health.policy, str(tmp_path), runner=health.run, unbound_stats=str(tmp_path / 'stats'))
        test.check_statistics()
        return {x['name']: x for x in test.results}
    monkeypatch.setattr(health, 'results', results)
    # not without space on the disk: Unbound would not start again, and then there are no names at all
    with monkeypatch.context() as patch:
        patch.setattr('lib.space.low', lambda path: True)
        for _ in range(20):
            assert health.check() == []
    assert calls == []
    # repaired at once, but Unbound is not restarted every ten minutes
    for _ in range(300):
        health.check()
    assert calls == ['bergfried statistics']
    alive.append(1)
    assert [x['action'] for x in health.check()] == ['release']


def test_quiet_after_a_start(tmp_path):
    firewall = Firewall(tmp_path)
    tls(tmp_path)
    firewall.squid, firewall.boot = False, firewall.now
    assert [firewall.minute() for _ in range(9)] == [[]] * 9
    assert firewall.minute()[0][0] == 'alert'


class Scanner(threading.Thread):
    """ c-icap: answers as told """
    def __init__(self, answer):
        super().__init__(daemon=True)
        self.answer, self.seen = answer, []
        self.socket = socket.create_server(('127.0.0.1', 0))
        self.url = 'icap://127.0.0.1:%d/avscan' % self.socket.getsockname()[1]
        self.start()

    def run(self):
        while True:
            client = self.socket.accept()[0]
            data = b''
            while not data.endswith(b'\r\n0\r\n\r\n'):
                data += client.recv(4096)
            self.seen.append(data)
            client.sendall(self.answer)
            client.close()


FOUND = b'ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, res-body=50\r\n\r\nHTTP/1.1 403 Forbidden\r\nVia: c-icap\r\n\r\n5\r\nVIRUS\r\n0\r\n\r\n'


def test_malware_scan(tmp_path):
    good, blind, broken = Scanner(FOUND), Scanner(b'ICAP/1.0 204 No Content\r\n\r\n'), Scanner(b'ICAP/1.0 500 Error\r\n\r\n')
    assert icap.finds_malware(good.url) == (True, 'the test virus was found')
    # sizes as announced
    head, _, rest = good.seen[0].partition(b'\r\n\r\n')
    sizes = [int(x.split(b'=')[1]) for x in head.split(b'Encapsulated: ')[1].split(b', ')]
    assert rest[sizes[1]:].startswith(b'HTTP/1.1 200') and rest[sizes[2]:].startswith(b'44\r\nX5O!P%@AP')
    assert not icap.finds_malware(blind.url)[0] and '500' in icap.finds_malware(broken.url)[1]
    assert 'does not answer' in icap.finds_malware('icap://127.0.0.1:1/avscan')[1]
    assert not icap.finds_malware('http://x/')[0]
    firewall = Firewall(tmp_path)
    good.seen.clear()
    tls(tmp_path, malware_scan=True, icap_response=good.url)
    for _ in range(6):
        assert firewall.minute() == []
    # not every minute as long as it works
    assert len(good.seen) == 2
    tls(tmp_path, malware_scan=True, icap_response=blind.url)
    assert [x for _ in range(7) for x in firewall.minute()] == [
        ('alert', 'Malware scan: the test virus was not found: is ClamAV running, are its signatures loaded?')]
    tls(tmp_path, malware_scan=False)
    firewall.minute()
    assert 'Malware scan' not in firewall.state['checks'] and 'scan' not in firewall.state


def test_saved_but_not_applied(tmp_path):
    """ as on the backup node after the synchronisation """
    config, policy, now = tmp_path / 'config.xml', tmp_path / 'policy.json', [1_800_000_000]
    text = '<opnsense><OPNsense><Bergfried><security><policy uuid="1"><name>%s</name></policy></security><devices><approved>%s</approved></devices></Bergfried></OPNsense></opnsense>'

    def save(name, approved=''):
        config.write_text(text % (name, approved))

    def apply():
        policy.write_text('{}')
        os.utime(policy, (now[0] + 5, now[0] + 5))

    def minute():
        now[0] += 60
        health = Health(POLICY, str(tmp_path), lambda *x: None, lambda x: '1', now[0], config=str(config), generated=str(tmp_path))
        health.check()
        return bool(health.state['settings']['policies']['changed'])
    save('a')
    apply()
    assert not minute() and not minute()
    save('b')
    assert minute() and minute()
    apply()
    assert not minute()
    # saved and applied at once
    save('c')
    apply()
    assert not minute() and not minute()
    save('c', '00:11:22:33:44:55')
    assert not minute()


class Box:
    """ a firewall with everything switched on, services can end and need a while to start """
    def __init__(self, tmp_path, **off):
        from lib.services import SERVICES, Services
        self.programs = {x[3] or 'suricata' for x in SERVICES}
        self.commands = {x[2]: x[3] or 'suricata' for x in SERVICES}
        config = tmp_path / 'config.xml'
        config.write_text('<opnsense><OPNsense>%s</OPNsense></opnsense>' % ''.join('<%s><general><enabled>%d</enabled></general></%s>' % (x[1].split('/')[0], x[1].split('/')[0] not in off, x[1].split('/')[0]) for x in SERVICES))
        os.utime(config, (1, 1))
        self.config = config
        self.calls, self.state, self.loaded, self.works = [], {}, True, True
        self.make = lambda: Services(str(config), self.run, self.configctl, lambda: 'clamd' in self.programs and self.loaded, sleep=lambda x: None, confirm=lambda: True)

    def run(self, args):
        return '1' if (args[-1] if '-x' in args else 'suricata') in self.programs else ''

    def configctl(self, command, what):
        self.calls.append('%s %s' % (command, what))
        if self.works:
            self.programs.add(self.commands[command])

    def minute(self, scan_failed=False):
        self.calls = []
        self.make().revive(self.state, scan_failed)
        return self.calls


def test_not_while_settings_change(tmp_path):
    """ just saved: whoever did it starts the services, two starts at once get in the way of each other """
    box = Box(tmp_path)
    box.programs.discard('suricata')
    os.utime(box.config)
    assert box.minute() == [] and not box.state
    os.utime(box.config, (1, 1))
    assert box.minute() == ['ids start']


def test_services_are_started_again(tmp_path):
    box = Box(tmp_path)
    assert box.minute() == []
    for program, command in (('squid', 'proxy'), ('unbound', 'unbound'), ('suricata', 'ids'), ('clamd', 'clamav')):
        box.programs.discard(program)
        assert box.minute() == [command + ' start'] and box.minute() == [] and not box.state
    # switched off by the administrator: stays off
    box = Box(tmp_path, proxy=True)
    box.programs.discard('squid')
    assert box.minute() == []


def test_scanner_first(tmp_path):
    """ c-icap without ClamAV lets everything pass """
    box = Box(tmp_path)
    box.programs -= {'clamd', 'c-icap'}
    box.loaded = False
    assert box.minute() == ['clamav start']
    # it loads its signatures, that takes a minute
    assert box.minute() == []
    box.loaded = True
    assert box.minute() == ['cicap start'] and box.minute() == []
    # both run, but the test virus comes through: c-icap was too early, for example after a start of the firewall
    assert box.minute(True) == ['cicap restart']
    box.loaded = False
    assert box.minute(True) == []


def test_not_forever(tmp_path):
    box = Box(tmp_path)
    box.works = False
    box.programs.discard('squid')
    assert sum(len(box.minute()) for _ in range(120)) == 8
    # back again: from the beginning
    box.programs.add('squid')
    box.minute()
    box.programs.discard('squid')
    assert box.minute() == ['proxy start']


def test_somebody_else_starts_it(tmp_path):
    box = Box(tmp_path)
    box.programs.discard('squid')
    services = box.make()
    services.sleep = lambda x: box.programs.add('squid')
    assert services.revive({}) == [] and box.calls == []


def test_event_of_a_start(tmp_path):
    class Stub:
        def revive(self, state, scan_failed):
            return ['ClamAV'] if state.setdefault('n', 0) == 0 else []
    firewall = Firewall(tmp_path)
    health = Health(POLICY, str(tmp_path), lambda *x: None, firewall.run, firewall.now, SelfTest, services=Stub())
    assert [(x['action'], x['detail']) for x in health.check()] == [('alert', 'ClamAV: did not run or did not work, started again')]


def test_deep_packet_inspection(tmp_path):
    """ the process alone says nothing """
    fw = Firewall(tmp_path, dict(POLICY, extensions={'BergfriedDpi': {'enabled': '1'}}))
    now, table = fw.now, 'bergfried_dpi_0123456789abcdef'
    rules = 'block drop in quick on vtnet1 inet from any to <%s>' % table
    answers = {'ifconfig': 'vtnet0 vtnet1 lo0', 'pfctl': rules}
    good = {'started': now - 5000, 'updated': now - 20, 'probe': now - 20, 'flows': 7, 'interfaces': [{'name': 'vtnet1', 'open': True}, {'name': 'ovpns1', 'open': False}]}
    (tmp_path / 'dpi_rules.json').write_text(json.dumps({'rules': [{'table': table, 'rule': {'type': 'block'}}, {'table': 'x', 'rule': None}, {'table': 'y', 'rule': {'type': 'pass'}}]}))

    def result(**changes):
        (tmp_path / 'dpi_stats.json').write_text(json.dumps(dict(good, **changes)))
        test = SelfTest(fw.policy, str(tmp_path), runner=lambda x: next((v for k, v in answers.items() if k in x[0]), '1'), now=now)
        return test._dpi_problems(json.loads((tmp_path / 'dpi_stats.json').read_text()))
    # a VPN that is switched off is no failure
    assert result() == []
    assert 'does not answer' in result(updated=now - 400)[0]
    assert 'not recognised' in result(probe=now - 400)[0] and 'not recognised' in result(probe=0)[0]
    assert 'vtnet1' in result(interfaces=[{'name': 'vtnet1', 'open': False}])[0]
    answers['pfctl'] = 'pass out all'
    assert '1 rules are not loaded' in result()[0]
    # just started
    assert result(started=now - 30, probe=0) == []


def test_lists_out_of_date(tmp_path):
    """ a source that is gone for good has to be noticed, a short failure and a list nobody uses any more not """
    fw = Firewall(tmp_path, dict(POLICY, enabled=True, policies=[], interfaces={}))
    now = fw.now

    def meta(name, success, attempt, error):
        file = tmp_path / 'lists' / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps({'last_success': now - success * 3600, 'last_attempt': now - attempt * 3600, 'error': error}))

    def result():
        test = SelfTest(fw.policy, str(tmp_path), runner=fw.run, now=now)
        test.check_lists()
        return [(x['status'], x['detail']) for x in test.results]
    meta('threat/c2.json', 20, 1, 'HTTP Error 503')
    meta('ads/pro.json', 60, 2, 'HTTP Error 503')
    meta('category/games.json', 5000, 4000, 'HTTP Error 404')
    assert result()[0][0] == 'warn'
    meta('threat/c2.json', 30, 1, 'HTTP Error 503')
    [(status, detail)] = result()
    assert status == 'fail' and 'threat/c2' in detail and 'last version of' in detail and 'ads' not in detail and 'games' not in detail
    # no attempt at all leaves no error behind
    (tmp_path / 'lists' / 'threat' / 'c2.json').unlink()
    (tmp_path / 'lists_checked').write_text('%d\n' % (now - 3 * 3600))
    assert result()[0][0] == 'warn'
    (tmp_path / 'lists_checked').write_text('%d\n' % (now - 8 * 3600))
    assert result()[0][0] == 'fail' and 'for 8 hours' in result()[0][1]
    fw.minute()
    assert ('alert' in [x[0] for x in fw.minute()]) and fw.state['checks']['List downloads']['failed']
