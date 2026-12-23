"""
Data volume per user and device, with a stand-in for the counters of pf
"""
import datetime
import ipaddress
import os
import re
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

    def read(self):
        return {x: self.bytes.get(x, (0, 0)) for x in self.tables['usage']}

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
        return set().union(*[found[x] for x in entries]), []

    def make(quotas, day='2026-12-23', enabled=True, users=None):
        return quota.Quota({'enabled': enabled, 'quotas': quotas}, str(tmp_path), KNOWN, USERS if users is None else users, lookup, lambda x: [x], ['203.0.113.0/24'], pf, datetime.date.fromisoformat(day))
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
    # both devices of the user, sent and received
    pf.move('10.0.0.5', 10, 50)
    pf.move('10.0.0.6', 0, 39)
    assert make(quotas).run() == [] and not pf.tables['over']
    pf.move('10.0.0.6', 0, 1)
    events = make(quotas).run()
    assert [(x['action'], x['user'], x['layer']) for x in events] == [('block', 'max', 'quota')] and 'max has used 100 MB, quota "q"' in events[0]['detail']
    assert pf.tables['over'] == {'10.0.0.5', '10.0.0.6'} and sorted(pf.cuts) == ['10.0.0.5', '10.0.0.6']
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
    assert pf.speeds == [500, 1000] and 'match in inet6 from <slow1000> to ! <inside> dnpipe (64006, 64007)' in pf.rules and set(quota.Pf.pipes(pf.speeds)) == set(range(64000, 64008))
    pf.move('10.0.0.6', 0, 150)
    assert [x['action'] for x in make(quotas).run()] == ['alert'] and pf.tables['slow1000'] == {'10.0.0.5', '10.0.0.6'} and not pf.tables['over'] and len(pf.cuts) == 2
    # the lower speed of two, a connection does not change its pipe
    pf.move('10.0.0.6', 0, 60)
    make(quotas).run()
    assert pf.tables['slow500'] == {'10.0.0.6'} and pf.tables['slow1000'] == {'10.0.0.5'} and pf.cuts[2:] == ['10.0.0.6']
    make(quotas, '2026-12-24').run()
    assert not pf.tables['slow500'] and not pf.tables['slow1000'] and len(pf.cuts) == 5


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
    assert found == {'enabled': True, 'quotas': [{'uuid': 'a', 'name': 'x', 'users': ['user:a', 'device:b'], 'networks': ['10.0.0.0/8'], 'exempt': [], 'limit': 5 * MB, 'period': 'week', 'action': 'block', 'speed': 1000}]}
    for empty in ({}, {'BergfriedQuota': {'enabled': '1', 'quotas': ''}}, {'BergfriedQuota': None}):
        assert quota.settings({'enabled': True, 'extensions': empty})['quotas'] == []
