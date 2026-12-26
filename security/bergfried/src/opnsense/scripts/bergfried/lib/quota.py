"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    How much data does everybody move over the internet, and who had enough?

    pf counts per address: the anchor bergfried_quota has a table with counters
    and one "match" rule, so every packet of a connection is counted, whatever
    rule lets it pass. Once a minute the counters become the usage of devices
    and of the users who are logged on there. The volume inside of the own
    networks does not count.

    A quota is per head: every user of a group and every device has its own. Who
    is over it gets an event and, with the action "block", no internet until the
    next day, week or month begins, with "slow" only little bandwidth (dummynet).
    DNS and the own networks still work.

    The anchor is only touched here and stays over reloads of the filter.
"""
import calendar
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import syslog
import time

from . import apptime
from .files import write

ANCHOR = 'bergfried_quota'
PFCTL, DNCTL = '/sbin/pfctl', '/sbin/dnctl'
# numbers of our pipes, far away from those of the traffic shaper (they begin at 10000)
PIPES = 64000
KEEP = 400
PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32', 'fc00::/7', 'fe80::/10', 'ff00::/8']
# where the proxies of this firewall wait: what is redirected to them goes to the internet
PROXIES = ['127.0.0.1/32', 'fd62:6572:6766::1/128']
# who is over it and why, for notice.py
NOTICE, NOTICE_PID = '/var/run/bergfried_notice.json', '/var/run/bergfried_notice.pid'
# the redirection to the notice is not here but in the main rules (bergfried.inc): on FreeBSD 15.1 a redirection to a proxy that comes later wins over the one of an anchor
RULES = """table <usage> persist counters
table <over> persist
table <inside> persist { %(inside)s }
table <near> persist { %(near)s }
match in from <usage> to ! <inside> label "bergfried_usage"
block return in quick proto { tcp, udp } from <over> to { %(proxies)s } port != 53 label "bergfried_quota"
block return in quick from <over> to ! <near> label "bergfried_quota"
"""


def settings(policy):
    """ page Data volume, OPNsense/BergfriedQuota """
    from .config import _as_list, _bool, _csv, _int
    raw = policy['extensions'].get('BergfriedQuota') or {}
    quotas = []
    for x in _as_list((raw.get('quotas') or {}).get('quota')) if isinstance(raw.get('quotas'), dict) else []:
        if isinstance(x, dict) and x.get('@uuid') and _bool(x.get('enabled'), True):
            quotas.append({'uuid': x['@uuid'], 'name': x.get('name') or '', 'users': _csv(x.get('users')), 'networks': _csv(x.get('networks')), 'exempt': _csv(x.get('exempt')),
                           'limit': _int(x.get('limit'), 5000, 1, 100000000) * 1000000, 'period': x.get('period') if x.get('period') in ('week', 'month') else 'day',
                           'action': x.get('action') if x.get('action') in ('block', 'slow') else 'report', 'speed': _int(x.get('speed'), 1000, 64, 1000000)})
    times = []
    for x in _as_list((raw.get('times') or {}).get('time')) if isinstance(raw.get('times'), dict) else []:
        if isinstance(x, dict) and x.get('@uuid') and _bool(x.get('enabled'), True) and _csv(x.get('apps')):
            times.append({'uuid': x['@uuid'], 'name': x.get('name') or '', 'apps': _csv(x.get('apps')), 'users': _csv(x.get('users')), 'networks': _csv(x.get('networks')),
                          'exempt': _csv(x.get('exempt')), 'limit': _int(x.get('minutes'), 60, 1, 10080), 'period': 'week' if x.get('period') == 'week' else 'day',
                          'action': 'block' if x.get('action') == 'block' else 'report'})
    return {'enabled': bool(policy['enabled'] and _bool(raw.get('enabled'))), 'quotas': quotas, 'times': times}


def time_tables(uuid):
    """ who has no time left, and the servers of the application """
    short = hashlib.sha1(uuid.encode()).hexdigest()[:12]
    return 'late_' + short, 'apps_' + short


def period(kind, today):
    """ :return: (first day, day on which it is over) """
    if kind == 'week':
        first = today - datetime.timedelta(days=today.weekday())
        return first, first + datetime.timedelta(days=7)
    if kind == 'month':
        first = today.replace(day=1)
        return first, first + datetime.timedelta(days=calendar.monthrange(today.year, today.month)[1])
    return today, today + datetime.timedelta(days=1)


def counters(text):
    """ "pfctl -T show -v" -> {address: (in, out)}, seen from the firewall: in is what the client sends """
    result, address = {}, None
    for line in text.splitlines():
        if line[:1].isspace() and line.startswith('\t'):
            found = re.match(r'\s+(In|Out)/(\w+):\s+\[ Packets: \d+\s+Bytes: (\d+)', line)
            if found and address and found[2] != 'Block':
                up, down = result.get(address, (0, 0))
                result[address] = (up + int(found[3]), down) if found[1] == 'In' else (up, down + int(found[3]))
        elif line.strip():
            address = line.split()[0]
            result.setdefault(address, (0, 0))
    return result


class Pf:
    def __init__(self, pfctl=PFCTL):
        self.pfctl = pfctl

    def run(self, *args, text=None):
        return subprocess.run([self.pfctl, '-a', ANCHOR, *args], input=text, capture_output=True, text=True)

    @staticmethod
    def rules(inside, speeds, times=()):
        """ every speed has a table and four pipes, up and down for IPv4 and IPv6: a mask knows only one of them """
        text = RULES % {'inside': ', '.join(['! ' + x for x in PROXIES] + inside), 'near': ', '.join(inside + ['127.0.0.0/8', PROXIES[1]]), 'proxies': ', '.join(PROXIES)}
        tables, slow = '', ''
        for i, speed in enumerate(speeds):
            tables += 'table <slow%d> persist\n' % speed
            for j, family in enumerate(('inet', 'inet6')):
                slow += 'match in %s from <slow%d> to ! <inside> dnpipe (%d, %d)\n' % (family, speed, PIPES + 4 * i + 2 * j, PIPES + 4 * i + 2 * j + 1)
        late = ''
        for uuid in times:
            who, servers = time_tables(uuid)
            tables += 'table <%s> persist\ntable <%s> persist\n' % (who, servers)
            late += 'block return in quick from <%s> to <%s> label "bergfried_quota"\n' % (who, servers)
        return tables + text.replace('match in from <usage>', slow + 'match in from <usage>', 1) + late

    @staticmethod
    def pipes(speeds):
        # the bandwidth at the end: dnctl takes a last word that begins with "/" for the name of a file
        return {PIPES + 4 * i + j: ['config', 'mask', *mask, 'bw', '%dKbit/s' % speed] for i, speed in enumerate(speeds)
                for j, mask in enumerate((('src-ip', '/32'), ('dst-ip', '/32'), ('src-ip6', '/128'), ('dst-ip6', '/128')))}

    def shape(self, speeds):
        """ the traffic shaper of OPNsense may have thrown our pipes away """
        if not speeds:
            return
        subprocess.run(['/sbin/kldload', '-n', 'dummynet'], capture_output=True)
        there = {int(x) for x in re.findall(r'^0*(\d+):', subprocess.run([DNCTL, 'pipe', 'show'], capture_output=True, text=True).stdout, re.M)}
        for number, words in self.pipes(speeds).items():
            if number not in there:
                done = subprocess.run([DNCTL, 'pipe', str(number), *words], capture_output=True, text=True)
                if done.returncode:
                    raise OSError('data volume, bandwidth: %s' % (done.stderr.strip().splitlines() or ['dnctl failed'])[-1])

    def load(self, rules):
        return self.run('-f', '-', text=rules)

    def loaded(self):
        return 'bergfried_usage' in self.run('-sr').stdout

    def replace(self, table, addresses):
        self.run('-q', '-t', table, '-T', 'replace', '-f', '-', text=''.join('%s\n' % x for x in sorted(addresses)))

    def main(self, state_dir, name, addresses):
        """ a table of the main rules, the file is for the next time OPNsense loads them """
        filename, text = os.path.join(state_dir, 'quota_%s.txt' % name), ''.join('%s\n' % x for x in sorted(addresses))
        try:
            write(filename, text, in_place=True)
        except OSError as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: %s' % exc)
        subprocess.run([self.pfctl, '-q', '-t', 'bergfried_' + name, '-T', 'replace', '-f', '-'], input=text, text=True, capture_output=True)

    def read(self):
        return counters(self.run('-t', 'usage', '-T', 'show', '-v').stdout)

    def table(self, name):
        return set(self.run('-t', name, '-T', 'show').stdout.split())

    def states(self):
        return subprocess.run([self.pfctl, '-vss'], capture_output=True, text=True, errors='replace').stdout

    def notice(self, people):
        """ the page for those who are over it, only while somebody is """
        try:
            with open(NOTICE_PID) as handle:
                pid = int(handle.read())
            os.kill(pid, 0)
        except (OSError, ValueError):
            pid = 0
        if not people:
            if pid:
                os.kill(pid, 15)
            if os.path.exists(NOTICE):
                os.unlink(NOTICE)
            return
        with os.fdopen(os.open(NOTICE + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as handle:
            json.dump(people, handle)
        shutil.chown(NOTICE + '.tmp', 'nobody')
        os.replace(NOTICE + '.tmp', NOTICE)
        if not pid:
            script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'notice.py')
            subprocess.run(['/usr/sbin/daemon', '-f', '-u', 'nobody', '-p', NOTICE_PID, sys.executable, script, NOTICE])

    def cut(self, address):
        subprocess.run([self.pfctl, '-k', address], capture_output=True)

    def flush(self):
        for what in ('nat', 'rules', 'Tables'):
            self.run('-q', '-F', what)


class Usage:
    """ days, who, how much """

    def __init__(self, filename):
        self.db = sqlite3.connect(filename, timeout=30)
        os.chmod(filename, 0o600)
        self.db.executescript('CREATE TABLE IF NOT EXISTS usage (day TEXT, who TEXT, up INTEGER, down INTEGER, PRIMARY KEY (day, who)) WITHOUT ROWID;'
                              'CREATE TABLE IF NOT EXISTS last (address TEXT PRIMARY KEY, up INTEGER, down INTEGER);'
                              'CREATE TABLE IF NOT EXISTS credit (day TEXT, who TEXT, bytes INTEGER);'
                              'CREATE TABLE IF NOT EXISTS minutes (day TEXT, quota TEXT, who TEXT, count INTEGER, PRIMARY KEY (day, quota, who)) WITHOUT ROWID;'
                              'CREATE TABLE IF NOT EXISTS over (quota TEXT, who TEXT, first TEXT, PRIMARY KEY (quota, who));'
                              # of the other firewall of a high availability pair
                              'CREATE TABLE IF NOT EXISTS peer_usage (day TEXT, who TEXT, up INTEGER, down INTEGER);'
                              'CREATE TABLE IF NOT EXISTS peer_credit (day TEXT, who TEXT, bytes INTEGER);'
                              'CREATE TABLE IF NOT EXISTS peer_minutes (day TEXT, quota TEXT, who TEXT, count INTEGER);')

    def last(self):
        return {x[0]: (x[1], x[2]) for x in self.db.execute('SELECT address, up, down FROM last')}

    def add(self, day, amounts, now):
        """ :param amounts: {who: (up, down)}, :param now: counters of pf, the next time only the difference counts """
        with self.db:
            self.db.executemany('INSERT INTO usage VALUES (?, ?, ?, ?) ON CONFLICT (day, who) DO UPDATE SET up = up + excluded.up, down = down + excluded.down',
                                [(day, k, v[0], v[1]) for k, v in amounts.items() if v[0] or v[1]])
            self.db.execute('DELETE FROM last')
            self.db.executemany('INSERT INTO last VALUES (?, ?, ?)', [(k, *v) for k, v in now.items()])

    def purge(self, today):
        with self.db:
            for table, column in (('usage', 'day'), ('minutes', 'day'), ('credit', 'day'), ('over', 'first')):
                self.db.execute('DELETE FROM %s WHERE %s < ?' % (table, column), [(today - datetime.timedelta(days=KEEP)).isoformat()])

    def total(self, first):
        """ :return: {who: [up, down, credit]} since this day """
        result = {x[0]: [x[1], x[2], 0] for x in self.db.execute('SELECT who, SUM(up), SUM(down) FROM (SELECT * FROM usage UNION ALL SELECT * FROM peer_usage) WHERE day >= ? GROUP BY who', [first.isoformat()])}
        for who, amount in self.db.execute('SELECT who, SUM(bytes) FROM (SELECT * FROM credit UNION ALL SELECT * FROM peer_credit) WHERE day >= ? GROUP BY who', [first.isoformat()]):
            if who in result:
                result[who][2] = amount
        return result

    def minute(self, day, quota, people):
        with self.db:
            self.db.executemany('INSERT INTO minutes VALUES (?, ?, ?, 1) ON CONFLICT (day, quota, who) DO UPDATE SET count = count + 1', [(day, quota, x) for x in people])

    def minutes(self, quota, first):
        return dict(self.db.execute('SELECT who, SUM(count) FROM (SELECT * FROM minutes UNION ALL SELECT * FROM peer_minutes) WHERE quota = ? AND day >= ? GROUP BY who', [quota, first.isoformat()]))

    def days(self, first):
        return [list(x) for x in self.db.execute("SELECT day, SUM(up), SUM(down) FROM (SELECT * FROM usage UNION ALL SELECT * FROM peer_usage) WHERE day >= ? AND who NOT LIKE 'user:%' GROUP BY day ORDER BY day", [first.isoformat()])]

    def forgive(self, who, today):
        """ what was used up to now does not count any more, in every period that is running """
        with self.db:
            for start in sorted({period(x, today)[0] for x in ('day', 'week', 'month')}, reverse=True):
                used = self.total(start).get(who)
                if used and used[0] + used[1] > used[2]:
                    # the day of today is in every period, older use is credited on its own days
                    self.db.execute('INSERT INTO credit VALUES (?, ?, ?)', [start.isoformat(), who, used[0] + used[1] - used[2]])
            self.db.execute('DELETE FROM over WHERE who = ?', [who])
            first = min(period('month', today)[0], period('week', today)[0]).isoformat()
            self.db.execute('DELETE FROM minutes WHERE who = ? AND day >= ?', [who, first])
            # the minutes on the other firewall come again with the next exchange
            self.db.execute('INSERT INTO minutes SELECT day, quota, who, -SUM(count) FROM peer_minutes WHERE who = ? AND day >= ? GROUP BY day, quota, who', [who, first])

    def here(self, who, first):
        """ has this firewall seen something of it, or only the other one? """
        return self.db.execute('SELECT 1 FROM usage WHERE who = ? AND day >= ? AND up + down > 0 LIMIT 1', [who, first.isoformat()]).fetchone() is not None

    PEER = {'usage': 4, 'credit': 3, 'minutes': 4}

    def own(self, today):
        """ what the other firewall has to know, never what it told us """
        first = min(period('month', today)[0], period('week', today)[0]).isoformat()
        return {x: self.db.execute('SELECT * FROM %s WHERE day >= ?' % x, [first]).fetchall() for x in self.PEER}

    def learn(self, data):
        with self.db:
            for table, width in self.PEER.items():
                texts = width - 1 if table != 'usage' else 2
                rows = [x for x in data.get(table) or [] if isinstance(x, list) and len(x) == width and all(isinstance(y, str) for y in x[:texts]) and all(isinstance(y, int) for y in x[texts:])]
                self.db.execute('DELETE FROM peer_' + table)
                self.db.executemany('INSERT INTO peer_%s VALUES (%s)' % (table, ', '.join('?' * width)), rows)

    def over(self):
        return {(x[0], x[1]): x[2] for x in self.db.execute('SELECT quota, who, first FROM over')}

    def set_over(self, found):
        with self.db:
            self.db.execute('DELETE FROM over')
            self.db.executemany('INSERT INTO over VALUES (?, ?, ?)', [(q, w, first) for (q, w), first in found.items()])

    def close(self):
        self.db.close()


def _hosts(addresses):
    """ the sources of users and devices write 10.0.0.5/32, everything here knows 10.0.0.5 """
    networks = [ipaddress.ip_network(x, strict=False) for x in addresses]
    return {str(x.network_address) for x in networks if x.num_addresses == 1}


def _inside(address, networks):
    address = ipaddress.ip_address(address)
    return any(address.version == x.version and address in x for x in networks)


class Quota:
    def __init__(self, wanted, state_dir, known, users, lookup, networks, own=(), pf=None, today=None):
        """
        :param known: {address: device}, lib/devices.py
        :param users: {address: name of the user who is logged on}
        :param lookup: function entries -> (addresses, notes), make_lookup() of the compiler
        :param networks: function name of a network -> [networks] or None
        :param own: networks that are connected here
        """
        self.wanted, self.known, self.users, self.lookup, self.networks, self.own = wanted, known, users, lookup, networks, list(own)
        self.file, self.marker, self.state_dir = os.path.join(state_dir, 'usage.db'), os.path.join(state_dir, 'quota_inside.txt'), state_dir
        # somebody has no time left, or has some again: the policies have to know
        self.changed = False
        self.pf, self.today = pf or Pf(), today or datetime.date.today()

    def device(self, address):
        """ a device has several addresses, one without a MAC address (VPN) only itself """
        return 'device:%s' % self.known[address]['mac'] if address in self.known else 'address:%s' % address

    def members(self, quota):
        """ :return: {address: who} """
        result = {}
        people = [x for x in quota['users'] if x.startswith(('user:', 'group:'))]
        things = [x for x in quota['users'] if x.startswith('device:')]
        away = _hosts(self.lookup(quota['exempt'])[0]) if quota['exempt'] else set()
        for value in quota['networks']:
            nets = [ipaddress.ip_network(x, strict=False) for x in self.networks(value) or []]
            for address in self.addresses:
                if _inside(address, nets):
                    result[address] = self.device(address)
        for address in _hosts(self.lookup(things)[0]) if things else ():
            result[address] = self.device(address)
        for address in _hosts(self.lookup(people)[0]) if people else ():
            # more than one device, one quota
            result[address] = 'user:%s' % self.users[address] if address in self.users else self.device(address)
        return {k: v for k, v in result.items() if k not in away}

    @property
    def addresses(self):
        return set(self.known) | set(self.users)

    def off(self):
        if os.path.exists(self.marker):
            self.pf.flush()
            self.pf.notice({})
            self.pf.main(self.state_dir, 'over', [])
            os.unlink(self.marker)
            self.late({})

    def run(self):
        """ once a minute  :return: events """
        if not self.wanted['enabled']:
            self.off()
            return []
        speeds = sorted({x['speed'] for x in self.wanted['quotas'] if x['action'] == 'slow'})
        text = Pf.rules(sorted(set(PRIVATE) | set(self.own)), speeds, [x['uuid'] for x in self.wanted['times'] if x['action'] == 'block'])
        self.pf.shape(speeds)
        try:
            with open(self.marker) as handle:
                same = handle.read() == text
        except (OSError, ValueError):
            same = False
        store = Usage(self.file)
        try:
            now = {}
            if same and self.pf.loaded():
                now = self.pf.read()
            else:
                answer = self.pf.load(text)
                if answer.returncode:
                    raise OSError('data volume: %s' % (answer.stderr.strip().splitlines() or ['pf does not take the rules'])[-1])
                with open(self.marker, 'w') as handle:
                    handle.write(text)
            self.count(store, now)
            return self.judge(store, speeds)
        finally:
            store.close()

    def count(self, store, now):
        amounts, last = {}, store.last()
        for address, (up, down) in now.items():
            before = last.get(address, (0, 0))
            if up < before[0] or down < before[1]:
                # the counters began again
                before = (0, 0)
            for who in {self.device(address)} | ({'user:%s' % self.users[address]} if address in self.users else set()):
                old = amounts.get(who, (0, 0))
                amounts[who] = (old[0] + up - before[0], old[1] + down - before[1])
        store.add(self.today.isoformat(), amounts, now)
        store.purge(self.today)

    def judge(self, store, speeds=()):
        known, found, blocked, events, counted = store.over(), {}, set(), [], set(self.addresses)
        slow, people, limited = {}, {}, set()
        for quota in self.wanted['quotas']:
            first, until = period(quota['period'], self.today)
            total, members = store.total(first), self.members(quota)
            counted.update(members)
            if quota['action'] != 'report':
                limited.update(members)
            for who in sorted(set(members.values())):
                used = total.get(who, [0, 0, 0])
                if used[0] + used[1] - used[2] < quota['limit']:
                    continue
                addresses = sorted(k for k, v in members.items() if v == who)
                found[(quota['uuid'], who)] = first.isoformat()
                if quota['action'] == 'block':
                    blocked.update(addresses)
                    people.update({x: {'name': quota['name'], 'limit': quota['limit'] // 1000000, 'period': quota['period'], 'until': until.isoformat()} for x in addresses})
                elif quota['action'] == 'slow':
                    # of two quotas the lower speed
                    slow.update({x: min(quota['speed'], slow.get(x, quota['speed'])) for x in addresses})
                if known.get((quota['uuid'], who)) != first.isoformat() and store.here(who, first):
                    events.append({'time': time.time(), 'layer': 'quota', 'action': 'block' if quota['action'] == 'block' else 'alert', 'src': addresses[0], 'dst': None, 'severity': 3,
                                   'user': who[5:] if who.startswith('user:') else None, 'detail': '%s has used %s MB, quota "%s"' % (self.name(who), round((used[0] + used[1]) / 1e6), quota['name'])})
        events += self.clock(store, known, found, counted)
        store.set_over(found)
        before = {x: self.pf.table(x) for x in ['usage', 'over'] + ['slow%d' % y for y in speeds]}
        self.pf.replace('usage', counted)
        self.pf.replace('over', blocked)
        self.pf.main(self.state_dir, 'near', set(PRIVATE) | set(self.own) | {'127.0.0.0/8', PROXIES[1]})
        self.pf.main(self.state_dir, 'over', blocked)
        self.pf.notice(people)
        # a connection that is older than the counter would never be counted: begin it again, only where a limit depends on it
        cut = blocked - before['over'] | limited - before['usage']
        for speed in speeds:
            now = {k for k, v in slow.items() if v == speed}
            self.pf.replace('slow%d' % speed, now)
            # an open connection keeps its pipe, or none
            cut |= now ^ before['slow%d' % speed]
        for address in cut:
            self.pf.cut(address)
        return events

    def late(self, over):
        """ for the source "quota:" of the policies """
        filename = os.path.join(self.state_dir, apptime.OVER)
        if {k: v for k, v in apptime.read(filename).items() if v} != {k: v for k, v in over.items() if v}:
            apptime.write(filename, over)
            self.changed = True

    def clock(self, store, known, found, counted):
        """ minutes per application """
        times, events, over = self.wanted['times'], [], {}
        if not times:
            self.late({})
            return events
        members = {x['uuid']: self.members(x) for x in times}
        servers = apptime.servers_of(self.state_dir, times, self.cache())
        used = apptime.used(self.state_dir, servers, set().union(*members.values()), self.pf.states())
        for quota in times:
            uuid, mine = quota['uuid'], members[quota['uuid']]
            counted.update(mine)
            amount = {}
            for address, size in used[uuid].items():
                if address in mine:
                    amount[mine[address]] = amount.get(mine[address], 0) + size
            store.minute(self.today.isoformat(), uuid, [k for k, v in amount.items() if v > apptime.ENOUGH])
            first, _ = period(quota['period'], self.today)
            spent = store.minutes(uuid, first)
            late = {x for x in set(mine.values()) if spent.get(x, 0) >= quota['limit']}
            for who in sorted(late):
                addresses = sorted(k for k, v in mine.items() if v == who)
                found[(uuid, who)] = first.isoformat()
                if quota['action'] == 'block':
                    over.setdefault(uuid, []).extend(addresses)
                if known.get((uuid, who)) != first.isoformat():
                    events.append({'time': time.time(), 'layer': 'quota', 'action': 'block' if quota['action'] == 'block' else 'alert', 'src': addresses[0], 'dst': None, 'severity': 3,
                                   'user': who[5:] if who.startswith('user:') else None, 'detail': '%s has used the %d minutes of "%s"' % (self.name(who), quota['limit'], quota['name'])})
            if quota['action'] == 'block':
                people, apps = time_tables(uuid)
                before = self.pf.table(people)
                self.pf.replace(apps, servers[uuid])
                self.pf.replace(people, over.get(uuid) or [])
                for address in set(over.get(uuid) or []) - before:
                    self.pf.cut(address)
        self.late(over)
        return events

    @staticmethod
    def cache():
        from .learn import dump_cache
        return dump_cache()

    def name(self, who):
        kind, value = who.split(':', 1)
        if kind == 'device':
            return next((x['name'] for x in self.known.values() if x['mac'] == value and x['name']), value)
        return value

    def status(self):
        """ for the page """
        result = {'enabled': self.wanted['enabled'], 'running': os.path.exists(self.marker) and self.pf.loaded(), 'rows': [], 'days': [], 'quotas': len(self.wanted['quotas'])}
        if not os.path.exists(self.file):
            return result
        store = Usage(self.file)
        try:
            totals = {x: store.total(period(x, self.today)[0]) for x in ('day', 'week', 'month')}
            result['days'] = store.days(self.today - datetime.timedelta(days=30))
            limits = {}
            for quota in self.wanted['quotas']:
                _, until = period(quota['period'], self.today)
                for who in set(self.members(quota).values()):
                    used = totals[quota['period']].get(who, [0, 0, 0])
                    limits.setdefault(who, []).append({'name': quota['name'], 'limit': quota['limit'], 'used': used[0] + used[1] - used[2], 'period': quota['period'], 'action': quota['action'], 'speed': quota['speed'],
                                                       'until': until.isoformat()})
            for quota in self.wanted['times']:
                first, until = period(quota['period'], self.today)
                spent = store.minutes(quota['uuid'], first)
                for who in set(self.members(quota).values()):
                    limits.setdefault(who, []).append({'name': quota['name'], 'limit': quota['limit'], 'used': spent.get(who, 0), 'period': quota['period'], 'action': quota['action'], 'unit': 'min',
                                                       'until': until.isoformat()})
            for who in set(totals['month']) | set(totals['week']) | set(limits):
                row = {'who': who, 'name': self.name(who), 'quotas': limits.get(who, [])}
                for key, total in totals.items():
                    row[key] = total.get(who, [0, 0, 0])[:2]
                result['rows'].append(row)
        finally:
            store.close()
        result['rows'].sort(key=lambda x: -sum(x['day']))
        result['rows'] = result['rows'][:2000]
        return result

    def exchange(self, data=None):
        """ :param data: of the other firewall, None: only tell  :return: ours """
        store = Usage(self.file)
        try:
            if isinstance(data, dict):
                store.learn(data)
            return store.own(self.today)
        finally:
            store.close()

    def forgive(self, who):
        store = Usage(self.file)
        try:
            store.forgive(who, self.today)
        finally:
            store.close()
