"""
    Copyright (c) 2026 The Bergfried Project
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    One event log for all Bergfried layers (like the traffic and security
    logs of FortiAnalyzer, without a second box):

      pf      hits of Bergfried rules        /var/log/filter/latest.log
      dns     blocked DNS queries            Unbound query log (duckdb)
      sni     TLS/QUIC server name blocks    /var/log/suricata/eve.json
      ips     other Suricata alerts          /var/log/suricata/eve.json
      dpi     protocols blocked by nDPI      /var/db/bergfried/dpi_events.jsonl
      av      malware found in downloads     /var/log/cicap/latest.log (c-icap)
      url     URL rules in decrypted pages   bergfried-icapd (os-bergfried-htmlfilter)
      ips     alerts in decrypted traffic    bergfried-icapd (os-bergfried-htmlfilter)
      dlp     data in uploads                bergfried-icapd (os-bergfried-htmlfilter)
      sandbox downloads that are malware     sandbox.py (os-bergfried-htmlfilter)
      cloud   use of cloud services          bergfried-icapd (os-bergfried-htmlfilter)
      waf     attacks on own web servers     bergfried-wafd (os-bergfried-waf)
      quarantine                             lib/quarantine.py

    "bergfried.py collect" runs every minute: it reads what is new since the
    last run, adds user names (os-bergfried-identity) and policy names,
    stores the events in SQLite (events.db, kept for the configured number of
    days) and writes each one to syslog (program bergfried), so OPNsense can
    show and forward it (System: Settings: Logging: Remote, e.g. to a SIEM).
"""
import json
import os
import re
import sqlite3
import syslog
import time

from .files import write
from .ips import group_of, original_sid
from .vulnerabilities import Vulnerabilities

FILTER_LOG = '/var/log/filter/latest.log'
EVE_LOG = '/var/log/suricata/eve.json'
CICAP_LOG = '/var/log/cicap/latest.log'
URL_EVENTS = '/var/db/bergfried-htmlfilter/stats/url_events.jsonl'
DLP_EVENTS = '/var/db/bergfried-htmlfilter/stats/dlp_events.jsonl'
SANDBOX_EVENTS = '/var/db/bergfried-htmlfilter/stats/sandbox_events.jsonl'
CLOUD_EVENTS = '/var/db/bergfried-htmlfilter/stats/cloud_events.jsonl'
IPS_EVENTS = '/var/db/bergfried-htmlfilter/stats/ips_events.jsonl'
WAF_EVENTS = '/var/db/bergfried-waf/events.jsonl'
SESSIONS_FILE = '/var/db/bergfried/identity/sessions.json'
SNI_SID_BASE = 3000000000
MAX_LINES = 200000          # per source and run, the rest follows next minute

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time REAL NOT NULL,
    layer TEXT NOT NULL,
    action TEXT NOT NULL,
    policy_uuid TEXT,
    policy TEXT,
    src TEXT,
    user TEXT,
    dst TEXT,
    dport INTEGER,
    proto TEXT,
    detail TEXT,
    severity INTEGER
);
CREATE INDEX IF NOT EXISTS events_time ON events (time);
CREATE INDEX IF NOT EXISTS events_src ON events (src, time);
CREATE INDEX IF NOT EXISTS events_user ON events (user, time);
"""
FIELDS = ('time', 'layer', 'action', 'policy_uuid', 'policy', 'src', 'user', 'dst', 'dport', 'proto', 'detail',
          'severity')
FILTERLOG = re.compile(r'filterlog(?:\[\d+\]:|\s+\S+\s+\S+\s+(?:\[[^\]]*\]|-))\s*(\d.*)$')
CICAP_VIRUS = re.compile(r'VIRUS DETECTED:\s*(?P<virus>[^,]+?)\s*,\s*http client ip:\s*(?P<ip>[0-9a-fA-F:.]+)'
                         r'(?:,\s*http user:\s*(?P<user>[^,]*))?(?:,\s*http url:\s*(?P<url>\S+))?')


class EventStore:
    def __init__(self, path, low=False):
        """ :param low: hardly any space on the disk """
        self.path, self.low = path, low
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30)
        try:
            if low:
                # without a file next to the database, for which there is no space
                self.db.execute('PRAGMA journal_mode = MEMORY')
            # sorting must not need space on the disk
            self.db.execute('PRAGMA temp_store = MEMORY')
            self.db.executescript(SCHEMA)
        except sqlite3.Error:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def add(self, events):
        rows = [tuple(e.get(f) for f in FIELDS) for e in events]
        if rows:
            self.db.executemany('INSERT INTO events (%s) VALUES (%s)' % (
                ','.join(FIELDS), ','.join('?' * len(FIELDS))), rows)
            self.db.commit()
        return len(rows)

    def after(self, number, limit=5000):
        """ for a central firewall: the next events behind this one, and the last number there is """
        cursor = self.db.execute('SELECT id, %s FROM events WHERE id > ? ORDER BY id LIMIT ?' % ','.join(FIELDS), (number, limit))
        rows = [list(x) for x in cursor.fetchall()]
        last = self.db.execute('SELECT MAX(id) FROM events').fetchone()[0] or 0
        return {'fields': ['id'] + list(FIELDS), 'rows': rows, 'last': last}

    def purge(self, days, now=None):
        cursor = self.db.execute('DELETE FROM events WHERE time < ?', ((now or time.time()) - days * 86400,))
        self.db.commit()
        return cursor.rowcount

    def shrink(self):
        """ the oldest fifth, when less than that is free inside of the file: new events go there and the file does not grow """
        unused, pages = (self.db.execute('PRAGMA ' + x).fetchone()[0] for x in ('freelist_count', 'page_count'))
        if unused * 5 < pages:
            self.db.execute('DELETE FROM events WHERE id <= (SELECT MIN(id) + (MAX(id) - MIN(id)) / 5 FROM events)')
            self.db.commit()

    def search(self, hours=24, layer=None, action=None, text=None, limit=100, offset=0, now=None):
        where = ['time >= ?']
        params = [(now or time.time()) - hours * 3600]
        if layer:
            where.append('layer = ?')
            params.append(layer)
        if action:
            where.append('action = ?')
            params.append(action)
        if text:
            where.append('(src LIKE ? OR user LIKE ? OR dst LIKE ? OR policy LIKE ? OR detail LIKE ?)')
            params.extend(['%%%s%%' % text] * 5)
        sql = ' AND '.join(where)
        total = self.db.execute('SELECT COUNT(*) FROM events WHERE %s' % sql, params).fetchone()[0]
        cursor = self.db.execute('SELECT * FROM events WHERE %s ORDER BY time DESC, id DESC LIMIT ? OFFSET ?' % sql,
                                 params + [limit, offset])
        columns = [x[0] for x in cursor.description]
        return total, [dict(zip(columns, row)) for row in cursor.fetchall()]

    def summary(self, hours=24, now=None):
        since = (now or time.time()) - hours * 3600

        def top(column, limit=10, extra=''):
            return [{'name': r[0], 'count': r[1]} for r in self.db.execute(
                'SELECT %s, COUNT(*) AS c FROM events WHERE time >= ? AND %s IS NOT NULL AND %s != \'\' %s '
                'GROUP BY 1 ORDER BY c DESC LIMIT %d' % (column, column, column, extra, limit), (since,))]
        return {
            'hours': hours,
            'by_layer': [{'layer': r[0], 'action': r[1], 'count': r[2]} for r in self.db.execute(
                'SELECT layer, action, COUNT(*) FROM events WHERE time >= ? GROUP BY 1, 2 ORDER BY 3 DESC',
                (since,))],
            'top_users': top('user'),
            'top_sources': top('src'),
            'top_policies': top('policy'),
            'top_destinations': top('dst'),
            'threats': top('detail', extra="AND layer IN ('ips', 'av')"),
        }


def to_syslog(event):
    """ one key=value line per event, easy to parse for a SIEM """
    parts = []
    for key in ('layer', 'action', 'policy', 'src', 'user', 'dst', 'dport', 'proto', 'detail', 'severity'):
        value = event.get(key)
        if value in (None, ''):
            continue
        # names from outside: no quotation mark ends the value, no new line begins an event of its own
        value = ''.join(x if x.isprintable() else ' ' for x in str(value)).replace('"', "'")
        parts.append('%s="%s"' % (key, value) if (' ' in value or '=' in value) else '%s=%s' % (key, value))
    return ' '.join(parts)


class Tail:
    """ new lines of growing, rotating log files; positions kept in the state """

    def __init__(self, state):
        self.state = state

    def lines(self, path, key, limit=MAX_LINES):
        real = os.path.realpath(path)
        try:
            stat = os.stat(real)
        except OSError:
            return []
        pos = self.state.get(key) or {}
        offset = pos.get('offset', 0)
        if pos.get('inode') != stat.st_ino or stat.st_size < offset:
            if not pos and not self.state.get('initialized'):
                # very first run: start at the end, no flood of old entries
                self.state[key] = {'inode': stat.st_ino, 'offset': stat.st_size}
                return []
            # rotated, truncated or new since the last run: from the start
            offset = 0
        result = []
        with open(real, 'rb') as handle:
            handle.seek(offset)
            while len(result) < limit:
                line = handle.readline()
                if not line or not line.endswith(b'\n'):
                    break
                offset += len(line)
                result.append(line.decode('utf-8', 'replace').rstrip('\n'))
        self.state[key] = {'inode': stat.st_ino, 'offset': offset}
        return result


def parse_filterlog(line):
    """ OPNsense filterlog CSV -> (label, action, dir, proto, src, dst, dport) or None """
    # RFC 5424 (OPNsense): "... filterlog 123 - [meta sequenceId="1"] 82,,,label,..."
    # BSD syslog:           "... filterlog[123]: 82,,,label,..."
    match = FILTERLOG.search(line)
    if match is None:
        return None
    fields = match.group(1).split(',')
    if len(fields) < 9:
        return None
    label, action, direction, version = fields[3], fields[6], fields[7], fields[8]
    try:
        if version == '4' and len(fields) >= 20:
            proto, src, dst = fields[16], fields[18], fields[19]
            dport = fields[21] if proto in ('tcp', 'udp') and len(fields) > 21 else None
        elif version == '6' and len(fields) >= 17:
            proto, src, dst = fields[12], fields[15], fields[16]
            dport = fields[18] if proto in ('tcp', 'udp') and len(fields) > 18 else None
        else:
            return None
        return label, action, direction, proto, src, dst, int(dport) if dport and dport.isdigit() else None
    except IndexError:
        return None


def _syslog_time(line, now):
    """ RFC 5424 or BSD timestamp at the start of a syslog line, now when unknown """
    match = re.match(r'^<\d+>1 (\S+)', line) or re.match(r'^(\d{4}-\d\d-\d\dT\S+)', line)
    if match:
        try:
            from datetime import datetime
            return datetime.fromisoformat(match.group(1).replace('Z', '+00:00')).timestamp()
        except ValueError:
            pass
    return now


class Collector:
    def __init__(self, state_dir, policy, label_map, users=None, filter_log=FILTER_LOG, eve_log=EVE_LOG,
                 cicap_log=CICAP_LOG, dpi_events=None, url_events=URL_EVENTS, now=None,
                 ips_events=IPS_EVENTS, waf_events=WAF_EVENTS, dlp_events=DLP_EVENTS, cloud_events=CLOUD_EVENTS, sandbox_events=SANDBOX_EVENTS):
        self.state_dir = state_dir
        self.policy = policy
        self.label_map = label_map
        self.users = users or {}
        self.filter_log = filter_log
        self.eve_log = eve_log
        self.cicap_log = cicap_log
        self.url_events = url_events
        self.ips_events = ips_events
        self.waf_events = waf_events
        self.dlp_events = dlp_events
        self.cloud_events = cloud_events
        self.sandbox_events = sandbox_events
        self.dpi_events = dpi_events or os.path.join(state_dir, 'dpi_events.jsonl')
        self.now = now or time.time()
        self.state_file = os.path.join(state_dir, 'collect_state.json')
        try:
            with open(self.state_file) as handle:
                self.state = json.load(handle)
        except (OSError, ValueError):
            self.state = {}
        self.tail = Tail(self.state)
        self.ips_groups = None
        self.marks = None
        self.inspected = set(x['uuid'] for x in policy['policies'] if x.get('inspect'))
        self.names = {x['uuid']: x['description'] or 'policy %d' % x['sequence'] for x in policy['policies']}

    def save(self):
        self.state['initialized'] = True
        write(self.state_file, self.state, in_place=True)

    def user(self, *addresses):
        for address in addresses:
            session = self.users.get(address or '')
            if session:
                return session.get('user')
        return None

    def event(self, **kwargs):
        event = {f: kwargs.get(f) for f in FIELDS}
        if event['policy_uuid'] and not event['policy']:
            event['policy'] = self.names.get(event['policy_uuid'])
        if not event.get('user'):
            event['user'] = self.user(event['src'], event['dst'])
        return event

    def pf(self, include_pass=False):
        result = []
        for line in self.tail.lines(self.filter_log, 'filter'):
            parsed = parse_filterlog(line)
            if parsed is None or parsed[0] not in self.label_map:
                continue
            label, action, direction, proto, src, dst, dport = parsed
            uuid, layer = self.label_map[label]
            if action == 'pass' and uuid in self.inspected:
                action = 'alert'
            elif action == 'pass' and not include_pass:
                continue
            result.append(self.event(time=_syslog_time(line, self.now), layer=layer, action=action,
                                     policy_uuid=uuid, src=src, dst=dst, dport=dport, proto=proto,
                                     detail=label if not uuid else None))
        return result

    def ips_policy(self, sid):
        """ name of the security policy whose copy of a rule reported something """
        if self.ips_groups is None:
            try:
                with open(os.path.join(self.state_dir, 'ips.json')) as handle:
                    names = {x['uuid']: x['name'] for x in self.policy.get('security', [])}
                    self.ips_groups = [', '.join(names.get(u, '?') for u in x['policies']) for x in json.load(handle)['groups']]
            except (OSError, ValueError, KeyError):
                self.ips_groups = []
        group = group_of(sid)
        return self.ips_groups[group] if group < len(self.ips_groups) else None

    def holes(self, sid, *addresses):
        """ the attack fits a hole that a scanner has found at one of these devices """
        if self.marks is None:
            self.marks = Vulnerabilities(self.state_dir).marks()
        found = self.marks(sid, [x for x in addresses if x])
        return ' - this device has this hole: %s' % ', '.join(found) if found else ''

    def eve(self):
        result = []
        for line in self.tail.lines(self.eve_log, 'eve'):
            if '"alert"' not in line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            alert = item.get('alert') or {}
            if item.get('event_type') != 'alert':
                continue
            sid = int(alert.get('signature_id') or 0)
            copy = original_sid(sid)
            bergfried = sid >= SNI_SID_BASE and str(alert.get('signature', '')).startswith('Bergfried')
            sni = (item.get('tls') or {}).get('sni') or (item.get('quic') or {}).get('sni') or bergfried and (item.get('http') or {}).get('hostname') or ''
            try:
                from datetime import datetime
                when = datetime.strptime(item['timestamp'], '%Y-%m-%dT%H:%M:%S.%f%z').timestamp()
            except (KeyError, ValueError):
                when = self.now
            action = 'block' if alert.get('action') == 'blocked' else 'alert'
            result.append(self.event(
                time=when, layer='sni' if bergfried else 'ips', action=action,
                policy=str(alert.get('signature', ''))[len('Bergfried: '):] if bergfried else
                self.ips_policy(sid) if copy else None,
                src=item.get('src_ip'), dst=sni or item.get('dest_ip'), dport=item.get('dest_port'),
                proto=str(item.get('proto', '')).lower(),
                detail=None if bergfried else '%s (%d)%s' % (alert.get('signature', ''), copy or sid, self.holes(copy or sid, item.get('src_ip'), item.get('dest_ip'))),
                severity=alert.get('severity')))
        return result

    def dpi(self):
        result = []
        for line in self.tail.lines(self.dpi_events, 'dpi'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            uuid = self.label_map.get(item.get('table'), (None, None))[0]
            result.append(self.event(time=item.get('time') or self.now, layer='dpi',
                                     action='alert' if item.get('action') == 'watch' else 'block',
                                     policy_uuid=uuid, src=item.get('src'), dst=item.get('dst'),
                                     detail=item.get('protocol')))
        return result

    def endpoint(self):
        """ a computer that reported an attack to Wazuh """
        result = []
        for line in self.tail.lines(os.path.join(self.state_dir, 'endpoint_events.jsonl'), 'endpoint'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            result.append(self.event(time=item.get('time') or self.now, layer='endpoint', action='alert', severity=1, src=item.get('src'),
                                     detail='%s: %s' % (item.get('name'), item.get('detail'))))
        return result

    def url(self):
        result = []
        for line in self.tail.lines(self.url_events, 'url'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            result.append(self.event(time=item.get('time') or self.now, layer='url', action='alert' if item.get('action') == 'alert' else 'block', policy=item.get('policy'),
                                     src=item.get('src'), dst=item.get('host'), detail=item.get('rule')))
        return result

    def waf(self):
        result = []
        for line in self.tail.lines(self.waf_events, 'waf'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if any(not x.get('id') for x in item.get('rules') or []):
                result.append(self.event(time=item.get('time') or self.now, layer='waf', action='block' if item.get('action') == 'block' else 'pass',
                                         policy=item.get('site'), src=item.get('src'), dst=item.get('host'), user=item.get('user') or None,
                                         detail=item['rules'][0].get('text')))
                continue
            rules = ', '.join('%s (%s)' % (x.get('text'), x.get('id')) for x in (item.get('rules') or [])[:3])
            result.append(self.event(time=item.get('time') or self.now, layer='waf', action='block' if item.get('action') == 'block' else 'alert',
                                     policy=item.get('site'), src=item.get('src'), dst=item.get('host'), proto='tcp', severity=2,
                                     detail='%s on %s %s' % (rules or 'too many points', item.get('method'), item.get('path'))))
        return result

    def dlp(self):
        result = []
        for line in self.tail.lines(self.dlp_events, 'dlp'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            result.append(self.event(time=item.get('time') or self.now, layer='dlp', action='block' if item.get('blocked') else 'alert',
                                     policy=item.get('rule'), src=item.get('src'), dst=item.get('host'), dport=443, proto='tcp',
                                     detail=item.get('what', '') + (' in %s' % item['file'] if item.get('file') else '')))
        return result

    def sandbox(self):
        result = []
        for line in self.tail.lines(self.sandbox_events, 'sandbox'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            # the client has the file already
            result.append(self.event(time=item.get('time') or self.now, layer='sandbox', action='alert', severity=1, src=item.get('src'), dst=item.get('host'),
                                     detail='%s is malware%s, score %s' % (item.get('name'), ' (%s)' % item['family'] if item.get('family') else '', item.get('score'))))
        return result

    def cloud(self):
        result = []
        for line in self.tail.lines(self.cloud_events, 'cloud'):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            size = item.get('size') or 0
            what = 'upload to %s%s' % (item.get('service'), ', %.1f MB' % (size / 1048576) if size > 52428 else '') if item.get('upload') else 'use of %s' % item.get('service')
            result.append(self.event(time=item.get('time') or self.now, layer='cloud', action='block' if item.get('blocked') else 'alert',
                                     policy=item.get('rule'), src=item.get('src'), dst=item.get('host'), dport=443, proto='tcp', detail=what))
        return result

    def decrypted(self):
        """ intrusion prevention in decrypted traffic, the same copies of the rules """
        result = []
        for line in self.tail.lines(self.ips_events, 'decrypted'):
            try:
                item = json.loads(line)
                sid = int(item.get('sid') or 0)
            except ValueError:
                continue
            copy = original_sid(sid)
            result.append(self.event(time=item.get('time') or self.now, layer='ips', action='block' if item.get('blocked') else 'alert',
                                     policy=self.ips_policy(sid) if copy else None, src=item.get('src'), dst=item.get('host'),
                                     dport=443, proto='tcp', severity=item.get('severity'),
                                     detail='%s (%d), decrypted' % (item.get('signature') or '', copy or sid)))
        return result

    def av(self):
        result = []
        for line in self.tail.lines(self.cicap_log, 'cicap'):
            match = CICAP_VIRUS.search(line)
            if match is None:
                continue
            user = (match.group('user') or '').strip()
            result.append(self.event(time=_syslog_time(line, self.now), layer='av', action='block',
                                     src=match.group('ip'), user=user if user not in ('', '-') else None,
                                     dst=match.group('url'), detail=match.group('virus').strip(), severity=1))
        return result

    def dns(self, db_path=None):
        """ blocked queries of Bergfried policies since the last run """
        from .report import UNBOUND_DB, _connection, _rows
        db_path = db_path or UNBOUND_DB
        last = float(self.state.get('dns_time') or (self.now - 60))
        result = []
        if not os.path.isfile(db_path):
            return result
        try:
            with _connection(db_path) as db:
                if db.connection is None:
                    return result
                rows = _rows(db.connection, """
                    SELECT time, client, domain, blocklist FROM query
                    WHERE time > ? AND action = 1 AND blocklist LIKE 'Bergfried%' ORDER BY time LIMIT 100000""",
                    [int(last)])
        except Exception as exc:
            syslog.syslog(syslog.LOG_ERR, 'bergfried: DNS log not readable (%s)' % exc)
            return result
        for row in rows:
            label = str(row['blocklist'] or '')[len('Bergfried: '):]
            policy = re.sub(r' \([^)]*\)$', '', label)
            result.append(self.event(time=float(row['time']), layer='dns', action='block', policy=policy,
                                     src=row['client'], dst=(row['domain'] or '').rstrip('.'), detail=label))
            last = max(last, float(row['time']))
        self.state['dns_time'] = last
        return result

    def collect(self, include_pass=False):
        events = []
        for name, source in (('pf', lambda: self.pf(include_pass)), ('dns', self.dns), ('eve', self.eve),
                             ('dpi', self.dpi), ('url', self.url), ('decrypted', self.decrypted), ('waf', self.waf), ('dlp', self.dlp), ('cloud', self.cloud), ('sandbox', self.sandbox), ('endpoint', self.endpoint),
                             ('av', self.av)):
            try:
                events.extend(source())
            except Exception as exc:
                syslog.syslog(syslog.LOG_ERR, 'bergfried: collecting %s events failed (%s)' % (name, exc))
        events.sort(key=lambda x: x['time'] or 0)
        return events


def label_map(state_dir):
    """ pf rule label -> (policy uuid, layer) """
    result = {
        'bergfried_enf_dot': (None, 'pf'), 'bergfried_enf_doh': (None, 'pf'), 'bergfried_enf_quic': (None, 'pf'),
        'bergfried_enf_ports': (None, 'pf'),
        'bergfried_quarantine': (None, 'quarantine'), 'bergfried_newdevices': (None, 'device'), 'bergfried_tls_quic': (None, 'pf'),
    }
    for name, layer in (('pf_rules.json', 'pf'), ('dpi_rules.json', 'dpi')):
        try:
            with open(os.path.join(state_dir, name)) as handle:
                for rule in json.load(handle).get('rules', []):
                    result[rule['table']] = (rule['uuid'], layer)
        except (OSError, ValueError, KeyError):
            continue
    return result


def load_users(path=SESSIONS_FILE):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}
