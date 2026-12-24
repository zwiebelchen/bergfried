"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Incidents: what belongs together in the event log, one entry per device.
    A single blocked download says little. A download, then even contacts to
    an unknown server and then an upload of personal data from the same
    computer is a story somebody has to look at.

    Every sign has a weight, the probability in percent that this device
    really has a problem. Different signs are combined like independent
    probabilities, repeats of the same sign add little:

        risk = 100 * (1 - (1 - w1/100) * (1 - w2/100) * ...)

    What was only reported weighs more than what was blocked. Signs of a
    device that are not more than a day apart belong to one incident. The
    first time an incident becomes serious, an event of the layer "incident"
    goes to the log, to syslog and, if wanted, to a mail and the quarantine.
"""
import ipaddress
import json
import math
import os
import re
import sqlite3
import time

from .threat import UUID_OUT

LAYERS = ('pf', 'dns', 'sni', 'url', 'ips', 'av', 'sandbox', 'behavior', 'endpoint', 'dlp', 'waf', 'quarantine', 'incident')
GAP = 86400
KEEP = 180 * 86400
IGNORE = 90 * 86400         # how long a false alarm is remembered
MEDIUM, HIGH = 40, 70
TIMELINE = 200
BATCH = 20000
# rules of Emerging Threats that describe an infected client, whoever sent the packet
INFECTED = re.compile(r'\b(MALWARE|TROJAN|CnC|C2|BACKDOOR|COINMINER|RANSOMWARE|WORM|MOBILE_MALWARE)\b', re.I)
RULE = re.compile(r'\((\d+)\)')

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device TEXT NOT NULL, name TEXT, user TEXT, first REAL NOT NULL, last REAL NOT NULL,
    risk INTEGER NOT NULL, status TEXT NOT NULL, note TEXT, reported INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS incidents_device ON incidents (device, last);
CREATE TABLE IF NOT EXISTS ignored (device TEXT NOT NULL, sign TEXT NOT NULL, time REAL NOT NULL, PRIMARY KEY (device, sign));
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""


def sign(event, local):
    """
    :param local: function, is this the address of a device in the own networks?
    :return: (address, kind, weight, what identifies it) or None
    """
    layer, action, src, dst = event['layer'], event['action'], event['src'], event['dst']
    detail, blocked = event['detail'] or '', event['action'] == 'block'
    threat = event['policy_uuid'] == UUID_OUT or (event['policy'] or '').startswith('Threat protection')
    if layer in ('pf', 'dns', 'sni'):
        return (src, 'control', 35 if blocked else 60, dst or '') if threat and local(src) else None
    if layer == 'url':
        # somebody clicked on it and nothing came through: only counts together with something else
        if (event['policy'] or '') == 'Fake sign-in pages' and local(src):
            # the page was seen, or something was even entered there
            return src, 'phishing', 60 if detail.startswith('data sent') else 40 if detail.startswith('opened anyway') else 15 if blocked else 25, dst or ''
        return (src, 'link', 20, dst or '') if threat and local(src) else None
    if layer == 'av':
        return (src, 'malware', 20, detail) if local(src) else None
    if layer == 'sandbox':
        return (src, 'malware', 65, detail) if local(src) else None
    if layer == 'endpoint':
        return (src, 'endpoint', 60, detail) if local(src) else None
    if layer == 'dlp':
        return (src, 'data', 10 if blocked else 25, event['policy'] or '') if local(src) else None
    if layer == 'behavior':
        kind = 'beacon' if detail.startswith('contacts ') else 'tunnel' if 'tunnel' in detail else 'names'
        return (src, kind, 25 if kind == 'beacon' else 45, dst or '') if local(src) else None
    if layer == 'waf':
        # an own computer attacks an own server, attacks from outside are everyday life
        return (src, 'attacks', 30 if blocked else 40, dst or '') if local(src) and action != 'pass' else None
    if layer == 'ips':
        severity = int(event['severity'] or 3)
        rule = RULE.search(detail)
        rule = rule.group(1) if rule else detail
        if INFECTED.search(detail):
            device = src if local(src) else dst if local(dst) else None
            return (device, 'infected', 45 if blocked else 65, rule) if device else None
        if local(src):
            weight = {1: (30, 40), 2: (8, 12)}.get(severity)
            return (src, 'attacks', weight[0 if blocked else 1], rule) if weight else None
        if local(dst):
            if ' - this device has this hole' in detail:
                return dst, 'attacked', 10 if blocked else 60, rule
            return (dst, 'attacked', 30, rule) if severity == 1 and not blocked else None
    return None


def risk(kinds):
    """ :param kinds: {kind: {'weight', 'count'}} """
    rest = 1.0
    for item in kinds.values():
        weight = min(90.0, item['weight'] * (1 + 0.1 * math.log2(max(1, item['count']))))
        rest *= 1 - weight / 100
    return int(round(100 * (1 - rest)))


def level(value):
    return 'high' if value >= HIGH else 'medium' if value >= MEDIUM else 'low'


class Incidents:
    def __init__(self, state_dir, networks=(), own=(), devices=None, names=None, now=None):
        """
        :param networks: networks of the internal side
        :param own: addresses of the firewall itself
        :param devices: {address: device} of lib/devices.py
        :param names: function, name of an address
        """
        self.now = now or time.time()
        self.networks = [ipaddress.ip_network(x, strict=False) for x in networks]
        self.own = set(str(x).split('/')[0] for x in own)
        self.devices = devices or {}
        self.names = names or (lambda address: '')
        self.known = {}
        self.db = sqlite3.connect(os.path.join(state_dir, 'incidents.db'), timeout=30)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def local(self, address):
        if address not in self.known:
            try:
                item = ipaddress.ip_address(address)
                self.known[address] = address not in self.own and any(x.version == item.version and item in x for x in self.networks)
            except (TypeError, ValueError):
                self.known[address] = False
        return self.known[address]

    def device(self, address):
        """ IPv4 and IPv6 of one device are one, VPN clients have only an address """
        return self.devices.get(address, {}).get('mac') or address

    def _state(self, key, value=None):
        if value is None:
            row = self.db.execute('SELECT value FROM state WHERE key = ?', (key,)).fetchone()
            return row[0] if row else None
        self.db.execute('INSERT OR REPLACE INTO state VALUES (?, ?)', (key, value))

    def update(self, events):
        """ :param events: connection to the event log  :return: new events of the layer "incident" """
        last = self._state('event')
        top = events.execute('SELECT MAX(id) FROM events').fetchone()[0] or 0
        if last is None or last > top:
            # a new log: the last day tells enough
            last = events.execute('SELECT MIN(id) FROM events WHERE time >= ?', (self.now - GAP,)).fetchone()[0]
            last = top if last is None else last - 1
        rows = events.execute(
            'SELECT id, time, layer, action, policy_uuid, policy, src, user, dst, detail, severity FROM events WHERE id > ? AND id <= ? AND layer IN (%s) '
            'ORDER BY id LIMIT %d' % (','.join('?' * len(LAYERS)), BATCH), (last, top) + LAYERS)
        columns = [x[0] for x in rows.description]
        rows = [dict(zip(columns, x)) for x in rows.fetchall()]
        ignored = set(self.db.execute('SELECT device, sign FROM ignored WHERE time >= ?', (self.now - IGNORE,)).fetchall())
        touched = {}
        for row in rows:
            if row['layer'] == 'quarantine':
                self._quarantine(row, touched)
                continue
            found = sign(row, self.local)
            if found is None:
                continue
            address, kind, weight, what = found
            device = self.device(address)
            if (device, '%s %s' % (kind, what)) in ignored:
                continue
            item = self._current(device, row['time'], touched) or self._new(device, row, touched)
            self._add(item, row, address, kind, weight, what)
        result = []
        for item in touched.values():
            value = risk(item['data']['kinds'])
            if value >= HIGH and not item['reported']:
                item['reported'] = 1
                address = item['data']['addresses'][-1]
                result.append({'time': self.now, 'layer': 'incident', 'action': 'alert', 'src': address, 'user': item['user'], 'severity': 1,
                               'dst': None, 'detail': 'incident %d, risk %d: %s' % (item['id'], value, ', '.join(item['data']['kinds']))})
            self.db.execute('UPDATE incidents SET name=?, user=?, first=?, last=?, risk=?, reported=?, data=? WHERE id=?', (
                self.names(item['data']['addresses'][-1]) or item['name'] if item['data']['addresses'] else item['name'],
                item['user'], item['first'], item['last'], value, item['reported'], json.dumps(item['data']), item['id']))
        self._state('event', rows[-1]['id'] if len(rows) == BATCH else top)
        self.db.execute('DELETE FROM incidents WHERE last < ?', (self.now - KEEP,))
        self.db.execute('DELETE FROM ignored WHERE time < ?', (self.now - IGNORE,))
        self.db.commit()
        return result

    @staticmethod
    def _load(row):
        item = dict(zip(('id', 'device', 'name', 'user', 'first', 'last', 'risk', 'status', 'note', 'reported', 'data'), row))
        item['data'] = json.loads(item['data'])
        return item

    def _current(self, device, when, touched):
        if device in touched and when - touched[device]['last'] < GAP:
            return touched[device]
        row = self.db.execute("SELECT * FROM incidents WHERE device = ? AND status = 'open' AND last > ? ORDER BY id DESC LIMIT 1",
                              (device, when - GAP)).fetchone()
        if row is None:
            return None
        touched[device] = self._load(row)
        return touched[device]

    def _new(self, device, row, touched):
        if device in touched:
            # more than a day later in the same run: write the older one down first
            old = touched[device]
            self.db.execute('UPDATE incidents SET last=?, risk=?, data=? WHERE id=?', (old['last'], risk(old['data']['kinds']), json.dumps(old['data']), old['id']))
        data = {'kinds': {}, 'addresses': [], 'timeline': []}
        cursor = self.db.execute('INSERT INTO incidents (device, name, user, first, last, risk, status, data) VALUES (?, ?, ?, ?, ?, 0, ?, ?)', (
            device, self.devices.get(row['src'], {}).get('name', ''), row['user'], row['time'], row['time'], 'open', json.dumps(data)))
        touched[device] = {'id': cursor.lastrowid, 'device': device, 'name': '', 'user': row['user'], 'first': row['time'], 'last': row['time'],
                           'risk': 0, 'status': 'open', 'note': None, 'reported': 0, 'data': data}
        return touched[device]

    def _add(self, item, row, address, kind, weight, what):
        data = item['data']
        entry = data['kinds'].setdefault(kind, {'count': 0, 'weight': 0, 'first': row['time'], 'signs': []})
        entry['count'] += 1
        entry['weight'] = max(entry['weight'], weight)
        text = '%s %s' % (kind, what)
        if text not in entry['signs'] and len(entry['signs']) < 100:
            entry['signs'].append(text)
        self._note(item, row, address, kind)

    @staticmethod
    def _note(item, row, address, kind):
        data = item['data']
        if address in data['addresses']:
            data['addresses'].remove(address)
        data['addresses'] = data['addresses'][-7:] + [address]
        item['first'], item['last'] = min(item['first'], row['time']), max(item['last'], row['time'])
        item['user'] = row['user'] or item['user']
        line = {'time': row['time'], 'kind': kind, 'layer': row['layer'], 'action': row['action'], 'dst': row['dst'], 'detail': row['detail'], 'count': 1}
        same = [x for x in data['timeline'][-20:] if all(x[k] == line[k] for k in ('kind', 'layer', 'action', 'dst', 'detail'))]
        if same:
            same[-1]['count'] += 1
            same[-1]['until'] = row['time']
        else:
            # how it began stays, the middle goes
            if len(data['timeline']) >= TIMELINE:
                del data['timeline'][TIMELINE // 2]
            data['timeline'].append(line)

    def _quarantine(self, row, touched):
        item = self._current(self.device(row['src']), row['time'], touched)
        if item is not None:
            self._note(item, row, row['src'], row['action'])

    def list(self, days=30):
        result = []
        for row in self.db.execute("SELECT * FROM incidents WHERE last >= ? ORDER BY status = 'open' DESC, risk DESC, last DESC LIMIT 1000",
                                   (self.now - days * 86400,)):
            item = self._load(row)
            data = item.pop('data')
            item.update(level=level(item['risk']), addresses=data['addresses'], timeline=data['timeline'],
                        kinds=[{'kind': k, 'count': v['count'], 'weight': v['weight']} for k, v in sorted(data['kinds'].items(), key=lambda x: x[1]['first'])])
            result.append(item)
        return result

    def close_incident(self, number, status, note=''):
        """ :param status: solved, or false: the same signs of this device do not count for 90 days """
        row = self.db.execute('SELECT * FROM incidents WHERE id = ?', (number,)).fetchone()
        if row is None or status not in ('open', 'solved', 'false'):
            return False
        item = self._load(row)
        signs = [(item['device'], x) for v in item['data']['kinds'].values() for x in v['signs']]
        self.db.executemany('DELETE FROM ignored WHERE device = ? AND sign = ?', signs)
        if status == 'false':
            self.db.executemany('INSERT OR REPLACE INTO ignored VALUES (?, ?, ?)', [x + (self.now,) for x in signs])
        self.db.execute('UPDATE incidents SET status = ?, note = ? WHERE id = ?', (status, note[:500], number))
        self.db.commit()
        return True
