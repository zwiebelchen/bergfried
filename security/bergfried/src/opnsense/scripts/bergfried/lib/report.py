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

    Dashboard data: DNS activity from the query log of Unbound (read only,
    with the same locking helper OPNsense uses for its own statistics) and
    pf counters of the Bergfried rules.
"""
import ipaddress
import json
import os
import re
import subprocess
import time

UNBOUND_DB = '/var/unbound/data/unbound.duckdb'
PFCTL = '/sbin/pfctl'
# what DuckDB says about a file it cannot read
DAMAGED = re.compile(r'not a valid DuckDB|corrupt|read enough bytes|replaying WAL|checksum|deserialize', re.I)
BERGFRIED_LABEL = 'Bergfried%'


class _connection:
    """
    The statistics of Unbound, read only. The helper of OPNsense waits for ever when the file is damaged (an empty one
    after a power failure is enough), and with it the event log and the supervision. Here "connection" is None then.
    """
    def __init__(self, path, patience=30):
        self.path, self.patience, self.connection, self.damage, self.error = path, patience, None, None, None

    def __enter__(self):
        if not os.path.isfile(self.path):
            return self
        import duckdb
        end = time.time() + self.patience
        while True:
            try:
                self.connection = duckdb.connect(database=self.path, read_only=True)
                self.connection.execute("SET TimeZone='UTC'")
                return self
            except Exception as exc:
                if self.connection is not None:
                    self.connection.close()
                    self.connection = None
                if not re.search(r'\block\b', str(exc), re.I) or time.time() > end:
                    self.error = '%s: %s' % (type(exc).__name__, str(exc).split('\n')[0][:200])
                    # no memory, no space, of another version: that says nothing about the content
                    if DAMAGED.search(str(exc)):
                        self.damage = self.error
                    return self
                time.sleep(.1)

    def __exit__(self, *args):
        if self.connection is not None:
            self.connection.close()


def unusable(path=UNBOUND_DB):
    """ for the repair, when the logger has ended for minutes: does it open for writing, as the logger does it?  :return: error or None """
    if not os.path.isfile(path):
        return None
    try:
        import duckdb
        db = duckdb.connect(database=path)
        try:
            # a file that lost its end opens all the same, and fails at the first table that was there: read all of them,
            # then what the logger does at its start
            tables = [x[0] for x in db.execute("SELECT table_name FROM information_schema.tables WHERE table_type = 'BASE TABLE'").fetchall()]
            for name in tables:
                db.execute('SELECT min(hash(x)) FROM "%s" x' % name).fetchall()
            if 'client' in tables:
                db.execute('DELETE FROM client')
            db.execute('CHECKPOINT')
        finally:
            db.close()
    except ImportError:
        return None
    except Exception as exc:
        # in use, no space, no memory; the logger itself takes care of another version
        if not re.search(r'\block\b|space|memory|version number', str(exc), re.I):
            return '%s: %s' % (type(exc).__name__, str(exc).split('\n')[0][:200])
    return None


def damage(path=UNBOUND_DB):
    """ :return: what is wrong with the statistics of Unbound, or None """
    try:
        with _connection(path, 5) as db:
            return db.damage
    except ImportError:
        return None


def _rows(connection, sql, params):
    cursor = connection.execute(sql, params)
    columns = [x[0] for x in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def dns_report(hours, db_path=UNBOUND_DB, now=None):
    now = int(now or time.time())
    since = now - int(hours) * 3600
    bucket = 600 if hours <= 1 else (3600 if hours <= 48 else 6 * 3600)
    result = {
        'available': False, 'hours': hours, 'bucket': bucket,
        'totals': {'queries': 0, 'blocked': 0, 'bergfried': 0, 'clients': 0},
        'series': [], 'top_blocked': [], 'top_clients': [], 'by_policy': [], 'forwarder_hint': None
    }
    try:
        import duckdb  # noqa: F401
    except ImportError:
        result['error'] = 'duckdb not available'
        return result
    if not os.path.isfile(db_path):
        result['error'] = 'no DNS query log (enable Reporting in Unbound)'
        return result
    with _connection(db_path) as db:
        con = db.connection
        if con is None:
            return result
        if not _rows(con, "SELECT table_name FROM information_schema.tables WHERE table_name = 'query'", []):
            return result
        result['available'] = True
        has_client_table = bool(_rows(
            con, "SELECT table_name FROM information_schema.tables WHERE table_name = 'client'", []))
        totals = _rows(con, """
            SELECT COUNT(*) AS queries,
                   COUNT(CASE WHEN action = 1 THEN 1 END) AS blocked,
                   COUNT(CASE WHEN action = 1 AND blocklist LIKE ? THEN 1 END) AS bergfried,
                   COUNT(DISTINCT client) AS clients
            FROM query WHERE time >= ?""", [BERGFRIED_LABEL, since])[0]
        result['totals'] = {k: int(v or 0) for k, v in totals.items()}
        result['series'] = [{k: int(v or 0) for k, v in row.items()} for row in _rows(con, """
            SELECT (time // ?) * ? AS t, COUNT(*) AS total, COUNT(CASE WHEN action = 1 THEN 1 END) AS blocked
            FROM query WHERE time >= ? GROUP BY 1 ORDER BY 1""", [bucket, bucket, since])]
        result['top_blocked'] = [{'domain': (r['domain'] or '').rstrip('.'), 'count': int(r['cnt']), 'blocklist': r['blocklist'] or '',
                                  'bergfried': (r['blocklist'] or '').startswith('Bergfried')}
                                 for r in _rows(con, """
            SELECT domain, blocklist, COUNT(*) AS cnt FROM query
            WHERE time >= ? AND action = 1 GROUP BY domain, blocklist ORDER BY cnt DESC LIMIT 25""", [since])]
        hostname = "h.hostname" if has_client_table else "NULL"
        join = "LEFT JOIN client h ON h.ipaddr = q.client" if has_client_table else ""
        result['top_clients'] = [{'client': r['client'], 'hostname': r['hostname'] or '', 'total': int(r['total']),
                                  'blocked': int(r['blocked'])}
                                 for r in _rows(con, """
            SELECT q.client AS client, ANY_VALUE(%s) AS hostname, COUNT(*) AS total,
                   COUNT(CASE WHEN q.action = 1 THEN 1 END) AS blocked
            FROM query q %s WHERE q.time >= ? GROUP BY q.client ORDER BY total DESC LIMIT 25""" % (hostname, join),
                [since])]
        result['by_policy'] = [{'label': r['blocklist'], 'count': int(r['cnt'])} for r in _rows(con, """
            SELECT blocklist, COUNT(*) AS cnt FROM query
            WHERE time >= ? AND action = 1 AND blocklist LIKE ? GROUP BY blocklist ORDER BY cnt DESC""",
            [since, BERGFRIED_LABEL])]
    result['forwarder_hint'] = forwarder_hint(result['top_clients'], result['totals']['queries'])
    return result


def forwarder_hint(top_clients, total):
    """
    One address sending most of the queries looks like a DNS forwarder
    (AdGuard Home, Windows DNS): Unbound then only sees that address.
    """
    if total < 200 or not top_clients:
        return None
    first = top_clients[0]
    try:
        address = ipaddress.ip_address(first['client'])
    except ValueError:
        return None
    if address.is_loopback:
        return None
    share = first['total'] / float(total)
    if share >= 0.6:
        return {'client': first['client'], 'hostname': first['hostname'], 'share': round(share * 100)}
    return None


def pf_report(rules_file, pfctl=PFCTL):
    """
    packets and states matched per Bergfried pf rule since the last filter reload
    :param rules_file: compiled rules (pf_rules.json) or a list of them (dpi_rules.json too)
    """
    tables = {}
    for filename in rules_file if isinstance(rules_file, (list, tuple)) else [rules_file]:
        try:
            with open(filename) as handle:
                tables.update({r['table']: r['uuid'] for r in json.load(handle).get('rules', [])})
        except (OSError, ValueError):
            continue
    if not tables:
        return {}
    try:
        output = subprocess.run([pfctl, '-vsr'], capture_output=True, text=True).stdout
    except OSError:
        return {}
    result = {}
    current = None
    for line in output.split('\n'):
        match = re.search(r'<(bergfried_(?:dpi_)?[0-9a-f]+)>', line)
        if match and not line.startswith(' '):
            current = tables.get(match.group(1))
            continue
        counters = re.search(r'Packets: (\d+)\s+Bytes: (\d+)\s+States: (\d+)', line)
        if counters and current:
            item = result.setdefault(current, {'packets': 0, 'bytes': 0, 'states': 0})
            item['packets'] += int(counters.group(1))
            item['bytes'] += int(counters.group(2))
            item['states'] += int(counters.group(3))
        elif not line.startswith(' '):
            current = None
    return result


def dpi_report(stats_file, limit=15):
    """ protocols recognised by the deep packet inspection (os-bergfried-dpi), since its start """
    try:
        with open(stats_file) as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {'available': False}
    protocols = {}
    for row in data.get('clients', []):
        name = row.get('protocol', '')
        item = protocols.setdefault(name, {'protocol': name, 'flows': 0, 'blocked': 0, 'clients': 0})
        item['flows'] += int(row.get('flows', 0))
        item['blocked'] += int(row.get('blocked', 0))
        item['clients'] += 1
    return {
        'available': True,
        'started': data.get('started'),
        'flows': int(data.get('flows', 0)),
        'blocked': int(data.get('blocked', 0)),
        'license': data.get('license', ''),
        'top_protocols': sorted(protocols.values(), key=lambda x: (-x['flows'], x['protocol']))[:limit],
    }
