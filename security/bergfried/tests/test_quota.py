"""
Data volume per user and device, with a stand-in for the counters of pf
"""
import datetime
import ipaddress
import os
import re
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'scripts', 'bergfried'))
from lib import quota  # noqa: E402

SHOW = """   10.0.0.5
\tCleared:     Wed Dec 23 16:00:00 2026
\tIn/Block:    [ Packets: 5                  Bytes: 500                ]
\tIn/Pass:     [ Packets: 12                 Bytes: 1000               ]
\tOut/Block:   [ Packets: 0                  Bytes: 0                  ]
\tOut/Pass:    [ Packets: 20                 Bytes: 30000              ]
   2001:db8::5
\tCleared:     Wed Dec 23 16:00:00 2026
\tIn/XPass:    [ Packets: 1                  Bytes: 7                  ]
"""
KNOWN = {'10.0.0.5': {'mac': 'aa:00:00:00:00:05', 'name': 'laptop'}, '2001:db8::5': {'mac': 'aa:00:00:00:00:05', 'name': 'laptop'}, '10.0.0.6': {'mac': 'aa:00:00:00:00:06', 'name': 'tablet'},
         '10.0.0.7': {'mac': 'aa:00:00:00:00:07', 'name': ''}}
USERS = {'10.0.0.5': 'max', '10.0.0.6': 'max', '10.9.0.2': 'eva'}
MB = 1000000


class Pf:
    def __init__(self):
        self.tables, self.bytes, self.rules, self.cuts, self.loads = {'usage': set(), 'over': set()}, {}, '', [], 0
        self.text = ''

    def load(self, rules):
        self.rules, self.bytes, self.loads = rules, {}, self.loads + 1
        self.tables = {x: set() for x in re.findall(r'^table <(\w+)>', rules, re.M)}
        return type('Answer', (), {'returncode': 0})

    def shape(self, speeds):
        self.speeds = speeds

    def loaded(self):
        return bool(self.rules)

    def replace(self, table, addresses):
        self.tables[table] = set(addresses)

    def table(self, name):
        return self.tables[name]

    def main(self, state_dir, name, addresses):
        self.shown = dict(getattr(self, 'shown', {}), **{name: set(addresses)})

    def read(self):
        return {x: self.bytes.get(x, (0, 0)) for x in self.tables['usage']}

    def states(self):
        return self.text

    def notice(self, people):
        self.people = people

    def cut(self, address):
        self.cuts.append(address)

    def flush(self):
        self.rules = ''

    def move(self, address, up, down):
        old = self.bytes.get(address, (0, 0))
        self.bytes[address] = (old[0] + up * MB, old[1] + down * MB)


def one(name='q', limit=100, period='day', action='block', users=(), networks=(), exempt=(), speed=1000):
    return {'speed': speed, 'uuid': name, 'name': name, 'users': list(users), 'networks': list(networks), 'exempt': list(exempt), 'limit': limit * MB, 'period': period, 'action': action}


@pytest.fixture
def world(tmp_path):
    pf = Pf()

    def lookup(entries):
        found = {'user:max': {'10.0.0.5', '10.0.0.6'}, 'user:eva': {'10.9.0.2'}, 'group:all': {'10.0.0.5', '10.0.0.6', '10.9.0.2'}, 'device:tablet': {'10.0.0.6'}}
        # with the length of the network, as lib/sources write them
        return {x + '/32' for x in set().union(*[found[x] for x in entries])}, []

    def make(quotas, day='2026-12-23', enabled=True, users=None, times=()):
        return quota.Quota({'enabled': enabled, 'quotas': quotas, 'times': list(times)}, str(tmp_path), KNOWN, USERS if users is None else users, lookup, lambda x: [x], ['203.0.113.0/24'], pf, datetime.date.fromisoformat(day))
    return pf, make


def test_counters():
    assert quota.counters(SHOW) == {'10.0.0.5': (1000, 30000), '2001:db8::5': (7, 0)} and quota.counters('') == {}


def test_periods():
    day = datetime.date(2026, 12, 23)
    assert [tuple(str(y) for y in quota.period(x, day)) for x in ('day', 'week', 'month')] == [('2026-12-23', '2026-12-24'), ('2026-12-21', '2026-12-28'), ('2026-12-01', '2027-01-01')]


def test_block(world):
    pf, make = world
    quotas = [one(users=['user:max']), one('all', 150, action='report', users=['group:all'])]
    assert make(quotas).run() == [] and pf.tables['usage'] == set(KNOWN) | set(USERS) and '203.0.113.0/24' in pf.rules
    # a download that runs already would never be counted: it has to begin again, but only once and only where a limit depends on it
    assert sorted(pf.cuts) == ['10.0.0.5', '10.0.0.6']
    pf.cuts.clear()
    # nobody twice, once as a user and once as an address
    assert sorted(x['who'] for x in make(quotas).status()['rows']) == ['user:eva', 'user:max']
    # both devices of the user, sent and received
    pf.move('10.0.0.5', 10, 50)
    pf.move('10.0.0.6', 0, 39)
    assert make(quotas).run() == [] and not pf.tables['over']
    pf.move('10.0.0.6', 0, 1)
    events = make(quotas).run()
    assert [(x['action'], x['user'], x['layer']) for x in events] == [('block', 'max', 'quota')] and 'max has used 100 MB, quota "q"' in events[0]['detail']
    assert pf.tables['over'] == {'10.0.0.5', '10.0.0.6'} and sorted(pf.cuts) == ['10.0.0.5', '10.0.0.6']
    assert pf.people['10.0.0.6'] == {'name': 'q', 'limit': 100, 'period': 'day', 'until': '2026-12-24'}
    # once is enough
    assert make(quotas).run() == [] and len(pf.cuts) == 2
    # only report: nobody is blocked for it
    pf.move('10.9.0.2', 100, 60)
    assert [(x['action'], x['user']) for x in make(quotas).run()] == [('alert', 'eva')] and '10.9.0.2' not in pf.tables['over']
    # midnight
    assert make(quotas, '2026-12-24').run() == [] and not pf.tables['over']


def test_slow(world):
    pf, make = world
    quotas = [one(users=['user:max'], action='slow'), one('b', 200, users=['device:tablet'], action='slow', speed=500)]
    make(quotas).run()
    pf.cuts.clear()
    assert pf.speeds == [500, 1000] and 'match in inet6 from <slow1000> to ! <inside> dnpipe (64006, 64007)' in pf.rules and set(quota.Pf.pipes(pf.speeds)) == set(range(64000, 64008))
    pf.move('10.0.0.6', 0, 150)
    assert [x['action'] for x in make(quotas).run()] == ['alert'] and pf.tables['slow1000'] == {'10.0.0.5', '10.0.0.6'} and not pf.tables['over'] and len(pf.cuts) == 2
    # the lower speed of two, a connection does not change its pipe
    pf.move('10.0.0.6', 0, 60)
    make(quotas).run()
    assert pf.tables['slow500'] == {'10.0.0.6'} and pf.tables['slow1000'] == {'10.0.0.5'} and pf.cuts[2:] == ['10.0.0.6']
    make(quotas, '2026-12-24').run()
    assert not pf.tables['slow500'] and not pf.tables['slow1000'] and len(pf.cuts) == 5


def flow(client, server, size, age=10, port=5000, proxy=True):
    show = lambda x, y: '%s[%d]' % (x, y) if ':' in x else '%s:%d' % (x, y)  # noqa: E731
    return 'all tcp %s <- %s       ESTABLISHED:ESTABLISHED\n   [1 + 2] wscale 7\n   age 00:%02d:%02d, expires in 23:59:59, 12:45 pkts, %d:%d bytes, rule 80\n' % (
        '%s (%s)' % (show('fd62:6572:6766::1' if ':' in server else '127.0.0.1', 3129), show(server, 443)) if proxy else show(server, 443), show(client, port), age // 60, age % 60, size // 2, size - size // 2)


def test_time(world, tmp_path, monkeypatch):
    pf, make = world
    cache = ['www.youtube.com. 300 IN CNAME ui.l.google.com.', 'ui.l.google.com. 300 IN A 142.250.1.1', 'r1.googlevideo.com. 300 IN AAAA 2a00:1450::1', 'mail.google.com. 300 IN A 142.250.1.9',
             'i.ytimg.com. 300 IN A 142.250.1.9']
    monkeypatch.setattr(quota.Quota, 'cache', staticmethod(lambda: cache))
    quota.apptime.write(str(tmp_path / 'learn.json'), {'quota-t': ['*.youtube.com', '*.googlevideo.com', '*.ytimg.com']})
    quota.apptime.write(str(tmp_path / 'learned.json'), {'quota-t': {'142.250.1.2': 1}})
    times = [{'uuid': 't', 'name': 'YouTube', 'apps': ['app:youtube'], 'users': ['user:max'], 'networks': [], 'exempt': [], 'limit': 2, 'period': 'day', 'action': 'block'}]
    people, apps = quota.time_tables('t')

    def minute(text, day='2026-12-23'):
        pf.text = text
        item = make([], day, times=times)
        return [x['detail'] for x in item.run()], item.changed
    # an old connection we never saw, a little in the background, somebody else, a server shared with other names
    assert minute(flow('10.0.0.5', '142.250.1.1', 9 * MB, 700) + flow('10.0.0.6', '142.250.1.2', 50000) + flow('10.9.0.2', '142.250.1.1', MB) + flow('10.0.0.5', '142.250.1.9', MB, port=5001)) == ([], False)
    row = lambda: next(y for x in make([], times=times).status()['rows'] if x['who'] == 'user:max' for y in x['quotas'])  # noqa: E731
    assert row()['used'] == 0 and pf.tables[apps] == {'142.250.1.1', '142.250.1.2', '2a00:1450::1'}
    # both devices in the same minute are one minute; the connection of before with what is new
    assert minute(flow('10.0.0.5', '142.250.1.1', 10 * MB, 760) + flow('10.0.0.6', '2a00:1450::1', MB, 30)) == ([], False) and row()['used'] == 1
    assert minute(flow('10.0.0.5', '142.250.1.1', 10 * MB, 820)) == ([], False) and row()['used'] == 1
    assert minute(flow('10.0.0.5', '142.250.1.2', MB, 20, proxy=False)) == (['max has used the 2 minutes of "YouTube"'], True)
    assert pf.tables[people] == {'10.0.0.5', '10.0.0.6'} and '10.0.0.6' in pf.cuts and row()['unit'] == 'min'
    from lib.sources.quota import Source
    assert Source(str(tmp_path)).resolve(['quota:t', 'quota:x']) == ({'10.0.0.5', '10.0.0.6'}, [])
    assert minute('') == ([], False)
    # more time, or the next day
    make([], times=times).forgive('user:max')
    assert minute('') == ([], True) and not pf.tables[people] and not Source(str(tmp_path)).resolve(['quota:t'])[0]


def test_time_policy(tmp_path):
    """ the policy that blocks by name: for nobody until the time is over """
    raw = {'enabled': '1', 'times': {'time': {'@uuid': 't', 'enabled': '1', 'name': 'x', 'apps': 'app:youtube', 'minutes': '30', 'period': 'day', 'action': 'block', 'users': 'user:a'}}}
    wanted = quota.settings({'enabled': True, 'extensions': {'BergfriedQuota': raw}})
    policy = quota.apptime.virtual_policies(wanted['times'])[0]
    assert (policy['users'], policy['selectors'], policy['uuid']) == (['quota:t'], ['app:youtube'], 'quota-t')
    from lib.learn import prepare
    from lib.providers import Resolution
    resolution = Resolution()
    resolution.domains = ['*.youtube.com']
    # only measured: addresses never block or steer through the policy itself
    assert prepare({'policies': [policy]}, {'quota-t': resolution}, str(tmp_path)) == ({}, {}) and quota.apptime.read(str(tmp_path / 'learn.json')) == {'quota-t': ['*.youtube.com']}


def test_counters_begin_again(world):
    pf, make = world
    quotas = [one(users=['device:tablet'])]
    make(quotas).run()
    pf.move('10.0.0.6', 0, 60)
    make(quotas).run()
    # start of the firewall: the anchor is empty
    pf.flush()
    make(quotas).run()
    assert pf.loads == 2
    pf.move('10.0.0.6', 0, 39)
    make(quotas).run()
    rows = {x['who']: x['day'] for x in make(quotas).status()['rows']}
    assert rows['device:aa:00:00:00:00:06'] == [0, 99 * MB] and rows['user:max'] == [0, 99 * MB]
    pf.bytes['10.0.0.6'] = (0, 1 * MB)
    assert make(quotas).run() and next(x for x in make(quotas).status()['rows'] if x['quotas'])['quotas'][0]['used'] == 100 * MB


def test_who(world):
    _, make = world
    item = make([])
    assert item.members(one(networks=['10.0.0.0/24'], exempt=['device:tablet'])) == {'10.0.0.5': 'device:aa:00:00:00:00:05', '10.0.0.7': 'device:aa:00:00:00:00:07'}
    # a user counts as a user, also when his device is in the network
    assert item.members(one(users=['user:eva'], networks=['10.0.0.0/8']))['10.9.0.2'] == 'user:eva'
    assert ipaddress.ip_address('2001:db8::5') and '2001:db8::5' not in item.members(one(networks=['10.0.0.0/8']))


def test_new_volume(world):
    pf, make = world
    quotas = [one(users=['user:max']), one('m', 300, 'month', users=['user:max']), one('w', 1000, 'week', users=['user:max'])]
    make(quotas, '2026-12-20').run()
    pf.move('10.0.0.5', 0, 250)
    make(quotas, '2026-12-20').run()
    pf.move('10.0.0.5', 0, 110)
    assert len(make(quotas).run()) == 2 and pf.tables['over']
    make(quotas).forgive('user:max')
    assert make(quotas).run() == [] and not pf.tables['over']
    used = {x['name']: x['used'] for x in next(y for y in make(quotas).status()['rows'] if y['who'] == 'user:max')['quotas']}
    assert used == {'q': 0, 'm': 0, 'w': 0}
    # what comes afterwards counts, and is reported again
    pf.move('10.0.0.5', 0, 100)
    assert [x['detail'][-3:] for x in make(quotas).run()] == ['"q"'] and make(quotas).status()['days'][-1][2] == 210 * MB


def test_two_firewalls(world, tmp_path):
    """ high availability: one quota for both, nothing counts twice, and a new volume counts on both """
    pf, make = world
    quotas = [one(users=['user:max'])]
    make(quotas).run()
    pf.move('10.0.0.5', 0, 60)
    assert make(quotas).run() == []
    other_pf, folder = Pf(), tmp_path / 'other'
    folder.mkdir()

    def other():
        return quota.Quota({'enabled': True, 'quotas': quotas, 'times': []}, str(folder), KNOWN, USERS, make(quotas).lookup, lambda x: [x], [], other_pf, datetime.date(2026, 12, 23))

    def exchange():
        # as over the wire
        import json
        answer = other().exchange(json.loads(json.dumps(make(quotas).exchange())))
        make(quotas).exchange(json.loads(json.dumps(answer)))
    other().run()
    exchange()
    # after a failover the other one goes on with 60 MB
    assert other().status()['days'][-1][2] == 60 * MB and other().run() == [] and not other_pf.tables['over']
    other_pf.move('10.0.0.5', 0, 50)
    assert [x['detail'] for x in other().run()] == ['max has used 110 MB, quota "q"'] and other_pf.tables['over']
    for _ in range(3):
        exchange()
    # known on both, blocked on both, and the numbers do not go back and forth
    make(quotas).run()
    assert pf.tables['over'] and make(quotas).status()['days'][-1][2] == other().status()['days'][-1][2] == 110 * MB
    make(quotas).forgive('user:max')
    exchange()
    assert make(quotas).run() == other().run() == [] and not pf.tables['over'] and not other_pf.tables['over']
    # rubbish is not taken
    make(quotas).exchange({'usage': [['2026-12-23', 'user:max', 'x', 1], 5], 'minutes': 'x' and None})
    assert make(quotas).status()['days'][-1][2] == 60 * MB


def test_off(world, tmp_path):
    pf, make = world
    make([]).run()
    assert pf.rules
    assert make([], enabled=False).run() == [] and not pf.rules
    pf.rules = 'untouched'
    make([], enabled=False).run()
    assert pf.rules == 'untouched' and make([], enabled=False).status()['running'] is False


def test_settings():
    raw = {'enabled': '1', 'quotas': {'quota': [{'@uuid': 'a', 'enabled': '1', 'name': 'x', 'limit': '5', 'period': 'week', 'action': 'block', 'users': 'user:a,device:b', 'networks': '10.0.0.0/8', 'exempt': ''}, {'@uuid': 'b', 'enabled': '0'}]}}
    found = quota.settings({'enabled': True, 'extensions': {'BergfriedQuota': raw}})
    assert found == {'enabled': True, 'quotas': [{'uuid': 'a', 'name': 'x', 'users': ['user:a', 'device:b'], 'networks': ['10.0.0.0/8'], 'exempt': [], 'limit': 5 * MB, 'period': 'week', 'action': 'block', 'speed': 1000}], 'times': []}
    for empty in ({}, {'BergfriedQuota': {'enabled': '1', 'quotas': ''}}, {'BergfriedQuota': None}):
        assert quota.settings({'enabled': True, 'extensions': empty})['quotas'] == []


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or not os.access('/var/db', os.W_OK), reason='PHP or OPNSENSE_CORE missing')
def test_rules_of_the_notice(tmp_path):
    os.makedirs('/var/db/bergfried', exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))

    def rules(enabled):
        (tmp_path / 'config.xml').write_text('<opnsense><OPNsense><Bergfried><general><enabled>1</enabled></general></Bergfried><BergfriedQuota><enabled>%s</enabled></BergfriedQuota></OPNsense></opnsense>' % enabled)
        done = subprocess.run(['php', os.path.join(here, 'rules_harness.php'), os.environ['OPNSENSE_CORE'], os.path.join(here, '..', 'src/etc/inc/plugins.inc.d/bergfried.inc'),
                               'bergfried_quota_firewall', str(tmp_path / 'config.xml')], capture_output=True, text=True)
        assert not done.stderr, done.stderr
        return ' '.join(done.stdout.split())
    assert rules(0) == ''
    text = rules(1)
    # encrypted traffic of them is blocked by the anchor and does not go to the web proxy before
    assert 'no rdr inet proto tcp from {<bergfried_over>} to {!<bergfried_near>} port {443}' in text
    assert 'table bergfried_over table bergfried_near' in text and 'anchor fw bergfried_quota head' in text
    for family, target in (('inet', '127.0.0.1'), ('inet6', 'fd62:6572:6766::1')):
        assert '1 rdr pass %s proto tcp from {<bergfried_over>} to {!<bergfried_near>} port {80} -> %s port 8099' % (family, target) in text, text


def test_notice(tmp_path):
    """ the page for somebody whose volume is used up """
    import json
    import urllib.request
    import notice
    (tmp_path / 'n.json').write_text(json.dumps({'127.0.0.1': {'name': 'Kids <b>', 'limit': 5000, 'period': 'day', 'until': '2026-12-24'}}))
    servers = notice.serve(str(tmp_path / 'n.json'), 0, ('127.0.0.1', '203.0.113.1'))
    assert len(servers) == 1
    url = 'http://127.0.0.1:%d/generate_204' % servers[0].server_address[1]

    def ask(language):
        with urllib.request.urlopen(urllib.request.Request(url, headers={'Accept-Language': language})) as answer:
            assert answer.status == 200 and answer.headers['Cache-Control'] == 'no-store'
            return answer.read().decode()
    assert 'Weiter geht es am <strong>24.12.2026</strong>' in ask('de-DE,de;q=0.9') and 'Kids &lt;b&gt;, 5000 MB per day' in ask('fr')
    (tmp_path / 'n.json').unlink()
    assert 'Quota' not in ask('en') and 'used up' in ask('en')
    servers[0].shutdown()
