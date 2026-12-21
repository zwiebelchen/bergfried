#!/usr/local/bin/python3

"""
    Copyright (c) 2026 zwiebelchen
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

    geoblockctl - country based pf tables and access statistics for OPNsense

    commands:
        update [--force]   download country data (rate limited, see MIN_INTERVAL)
        load               (re)fill pf tables for all configured lists
        collect            parse new filter log lines into the statistics db
        stats [--hours N] [--interfaces a,b] [--action pass|block|all]
        status             json status for the gui
        lookup <ip>        country of an address
"""

import argparse
import bisect
import configparser
import fcntl
import glob
import io
import ipaddress
import json
import os
import pickle
import re
import shutil
import sqlite3
import subprocess
import syslog
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

VERSION = '1.0'
CONFIG_FILE = os.environ.get('GEOBLOCK_CONFIG', '/usr/local/etc/geoblock/geoblock.conf')
DB_DIR = os.environ.get('GEOBLOCK_DBDIR', '/var/db/geoblock')
FILTER_LOG_DIR = os.environ.get('GEOBLOCK_LOGDIR', '/var/log/filter')
OPNSENSE_GEOIP_DIR = os.environ.get('GEOBLOCK_OPNGEOIP', '/usr/local/share/GeoIP/alias')
PFCTL = os.environ.get('GEOBLOCK_PFCTL', '/sbin/pfctl')

TABLE_PREFIX = '__geoblock_'

# ipdeny.com fair usage: max. 5000 zone downloads/day/IP, max. 5 concurrent connections,
# 0.5-1s pause between requests (https://www.ipdeny.com/usagelimits.php).
# We only fetch two archives (all countries, IPv4 + IPv6), one after another, and never
# more often than once every 24 hours, whatever the configuration or command line says.
MIN_INTERVAL = 24 * 3600
RETRY_AFTER_FAILURE = 3600
REQUEST_PAUSE = 1.0
USER_AGENT = 'OPNsense-os-geoblock/%s' % VERSION

SOURCES = {
    'ipdeny': {
        'IPv4': 'https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz',
        'IPv6': 'https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz',
    }
}

PROTOS = ('IPv4', 'IPv6')


def log(msg, prio=syslog.LOG_NOTICE):
    syslog.syslog(prio, msg)


class Lock:
    def __init__(self, name):
        os.makedirs(DB_DIR, exist_ok=True)
        self._fh = open(os.path.join(DB_DIR, '%s.lock' % name), 'a+')

    def __enter__(self):
        fcntl.flock(self._fh, fcntl.LOCK_EX)
        return self

    def __exit__(self, *args):
        fcntl.flock(self._fh, fcntl.LOCK_UN)
        self._fh.close()


def write_atomic(filename, data, mode='w'):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    tmp = '%s.tmp%d' % (filename, os.getpid())
    with open(tmp, mode) as f_out:
        f_out.write(data)
    os.replace(tmp, filename)


def read_json(filename, default):
    try:
        with open(filename) as f_in:
            return json.load(f_in)
    except (OSError, ValueError):
        return default


# --------------------------------------------------------------------------- config

class Settings:
    def __init__(self, filename=CONFIG_FILE):
        cnf = configparser.ConfigParser()
        cnf.read(filename)
        gen = cnf['general'] if cnf.has_section('general') else {}
        self.enabled = gen.get('enabled', '0') == '1'
        self.source = gen.get('source', 'ipdeny') or 'ipdeny'
        try:
            hours = int(gen.get('update_interval', '24'))
        except ValueError:
            hours = 24
        self.update_interval = max(MIN_INTERVAL, hours * 3600)
        self.stats_enabled = gen.get('stats_enabled', '1') == '1'
        try:
            self.stats_retention = max(1, int(gen.get('stats_retention', '30')))
        except ValueError:
            self.stats_retention = 30
        self.lists = []
        for section in cnf.sections():
            if section.startswith('list:'):
                item = cnf[section]
                self.lists.append({
                    'name': item.get('name', ''),
                    'enabled': item.get('enabled', '0') == '1',
                    'countries': [x.strip().upper() for x in item.get('countries', '').split(',') if x.strip()],
                    'proto': [x.strip() for x in item.get('proto', 'IPv4,IPv6').split(',') if x.strip() in PROTOS],
                })


# --------------------------------------------------------------------------- country data

class CountryData:
    """ normalized country data: <DB_DIR>/data/<source>/<proto>/<CC> (one network per line) """

    def __init__(self, source):
        self.source = source
        if source == 'opnsense':
            self.base = None
        else:
            self.base = os.path.join(DB_DIR, 'data', source)

    def path(self, proto, cc):
        if self.base is None:
            return os.path.join(OPNSENSE_GEOIP_DIR, '%s-%s' % (cc, proto))
        return os.path.join(self.base, proto, cc)

    def countries(self, proto):
        if self.base is None:
            return sorted(
                os.path.basename(x).split('-')[0] for x in glob.glob(os.path.join(OPNSENSE_GEOIP_DIR, '*-%s' % proto))
            )
        return sorted(os.listdir(os.path.join(self.base, proto))) if os.path.isdir(os.path.join(self.base, proto)) else []

    def networks(self, proto, cc):
        try:
            with open(self.path(proto, cc)) as f_in:
                for line in f_in:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        yield line
        except OSError:
            return

    def available(self):
        return len(self.countries('IPv4')) > 0


def fetch(url, last_modified=None):
    """ returns (status, payload, last_modified) """
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    if last_modified:
        req.add_header('If-Modified-Since', last_modified)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, resp.read(), resp.headers.get('Last-Modified')
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, None, last_modified
        raise


def extract_zones(payload, target):
    """ extract <cc>.zone files from tar.gz payload into target/<CC>, return country count """
    os.makedirs(target, exist_ok=True)
    count = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as tar:
        for member in tar.getmembers():
            name = os.path.basename(member.name)
            if not member.isfile() or not re.fullmatch(r'[a-z]{2}\.zone', name):
                continue
            content = tar.extractfile(member).read().decode('ascii', errors='ignore')
            nets = []
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    nets.append(str(ipaddress.ip_network(line, strict=False)))
                except ValueError:
                    continue
            with open(os.path.join(target, name[:2].upper()), 'w') as f_out:
                f_out.write('\n'.join(nets) + '\n')
            count += 1
    return count


def cmd_update(settings, force=False):
    state_file = os.path.join(DB_DIR, 'update_state.json')
    state = read_json(state_file, {})
    now = time.time()
    result = {'source': settings.source, 'downloaded': False}

    if settings.source == 'opnsense':
        # data is maintained by OPNsense core (Firewall: Aliases: GeoIP settings), never fetched by us
        result['message'] = 'using OPNsense GeoIP data, nothing to download'
        sources = glob.glob(os.path.join(OPNSENSE_GEOIP_DIR, '*-IPv4'))
        newest = max([os.path.getmtime(x) for x in sources] or [0])
        idx = index_file(settings.source)
        if sources and (not os.path.isfile(idx) or os.path.getmtime(idx) < newest):
            # core refreshed its data: rebuild our index and reload the tables
            result['downloaded'] = True
            result['message'] = 'OPNsense GeoIP data changed, tables refreshed'
    elif settings.source not in SOURCES:
        result['message'] = 'unknown source %s' % settings.source
    else:
        src_state = state.get(settings.source, {})
        data = CountryData(settings.source)
        have_data = data.available()
        last_ok = src_state.get('last_success', 0)
        last_try = src_state.get('last_attempt', 0)
        next_allowed = 0
        if have_data:
            # --force only skips a configured interval above the hard 24h floor, never the floor itself
            next_allowed = last_ok + (MIN_INTERVAL if force else settings.update_interval)
        if last_try > last_ok:
            # last attempt failed: retry at most hourly
            next_allowed = max(next_allowed, last_try + RETRY_AFTER_FAILURE)

        if now < next_allowed:
            result['message'] = 'skipped, next download allowed at %s' % time.strftime(
                '%Y-%m-%d %H:%M:%S', time.localtime(next_allowed)
            )
            result['next_allowed'] = next_allowed
        else:
            src_state['last_attempt'] = now
            state[settings.source] = src_state
            write_atomic(state_file, json.dumps(state))
            tmp_dir = tempfile.mkdtemp(prefix='geoblock.', dir=DB_DIR)
            try:
                modified = False
                for idx, proto in enumerate(PROTOS):
                    if idx > 0:
                        time.sleep(REQUEST_PAUSE)
                    lm = src_state.get('last_modified', {}).get(proto) if have_data else None
                    status, payload, new_lm = fetch(SOURCES[settings.source][proto], lm)
                    if status == 304:
                        shutil.copytree(os.path.join(data.base, proto), os.path.join(tmp_dir, proto))
                        continue
                    count = extract_zones(payload, os.path.join(tmp_dir, proto))
                    if count < (150 if proto == 'IPv4' else 100):
                        raise ValueError('%s archive contains only %d countries, refusing' % (proto, count))
                    src_state.setdefault('last_modified', {})[proto] = new_lm
                    modified = True
                if modified or not have_data:
                    old = data.base + '.old'
                    shutil.rmtree(old, ignore_errors=True)
                    if os.path.isdir(data.base):
                        os.rename(data.base, old)
                    os.makedirs(os.path.dirname(data.base), exist_ok=True)
                    os.rename(tmp_dir, data.base)
                    shutil.rmtree(old, ignore_errors=True)
                src_state['last_success'] = time.time()
                src_state.pop('error', None)
                result['downloaded'] = modified
                result['message'] = 'updated' if modified else 'not modified'
                log('geoblock: %s data %s' % (settings.source, result['message']))
            except Exception as e:
                src_state['error'] = str(e)
                result['message'] = 'download failed: %s' % e
                log('geoblock: download from %s failed: %s' % (settings.source, e), syslog.LOG_ERR)
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                state[settings.source] = src_state
                write_atomic(state_file, json.dumps(state))
    if result.get('downloaded') or not os.path.isfile(index_file(settings.source)):
        build_index(settings.source)
    return result


# --------------------------------------------------------------------------- lookup index

def index_file(source):
    return os.path.join(DB_DIR, 'index_%s.pickle' % source)


def build_index(source):
    """ sorted, merged (start, end, cc) ranges per address family for fast lookups """
    data = CountryData(source)
    index = {}
    for proto in PROTOS:
        ranges = []
        for cc in data.countries(proto):
            for net in data.networks(proto, cc):
                try:
                    n = ipaddress.ip_network(net, strict=False)
                except ValueError:
                    continue
                ranges.append((int(n.network_address), int(n.broadcast_address), cc))
        ranges.sort()
        merged = []
        for start, end, cc in ranges:
            if merged and merged[-1][2] == cc and merged[-1][1] + 1 >= start:
                merged[-1][1] = max(merged[-1][1], end)
            elif merged and start <= merged[-1][1]:
                continue  # overlapping data from another country, first one wins
            else:
                merged.append([start, end, cc])
        index[proto] = {
            'starts': [x[0] for x in merged],
            'ends': [x[1] for x in merged],
            'cc': [x[2] for x in merged],
        }
    if index['IPv4']['starts']:
        write_atomic(index_file(source), pickle.dumps(index), 'wb')
    return index


class Lookup:
    def __init__(self, source):
        self._index = None
        try:
            with open(index_file(source), 'rb') as f_in:
                self._index = pickle.load(f_in)
        except (OSError, pickle.PickleError, EOFError):
            self._index = build_index(source)

    def country(self, address):
        try:
            addr = ipaddress.ip_address(address)
        except ValueError:
            return None
        if not addr.is_global:
            return None
        idx = self._index['IPv4' if addr.version == 4 else 'IPv6']
        value = int(addr)
        pos = bisect.bisect_right(idx['starts'], value) - 1
        if pos >= 0 and idx['ends'][pos] >= value:
            return idx['cc'][pos]
        return '??'


# --------------------------------------------------------------------------- pf tables

def collapse(networks):
    v4, v6 = [], []
    for net in networks:
        try:
            n = ipaddress.ip_network(net, strict=False)
        except ValueError:
            continue
        (v4 if n.version == 4 else v6).append(n)
    return [str(x) for x in ipaddress.collapse_addresses(v4)] + [str(x) for x in ipaddress.collapse_addresses(v6)]


def pf_table_replace(table, filename):
    sp = subprocess.run([PFCTL, '-t', table, '-T', 'replace', '-f', filename], capture_output=True, text=True)
    return sp.returncode == 0, sp.stderr.strip()


def pf_table_flush(table):
    subprocess.run([PFCTL, '-t', table, '-T', 'flush'], capture_output=True, text=True)


def pf_tables():
    sp = subprocess.run([PFCTL, '-sT'], capture_output=True, text=True)
    return [x.strip() for x in sp.stdout.split('\n') if x.strip()]


def cmd_load(settings):
    data = CountryData(settings.source)
    table_dir = os.path.join(DB_DIR, 'tables')
    os.makedirs(table_dir, exist_ok=True)
    result = {'tables': {}}
    wanted = set()
    for item in settings.lists:
        table = TABLE_PREFIX + item['name']
        if not item['enabled'] or not settings.enabled or not item['name']:
            continue
        wanted.add(table)
        networks = []
        for proto in item['proto']:
            for cc in item['countries']:
                networks.extend(data.networks(proto, cc))
        entries = collapse(networks)
        filename = os.path.join(table_dir, '%s.txt' % item['name'])
        write_atomic(filename, '\n'.join(entries) + '\n')
        ok, msg = pf_table_replace(table, filename)
        result['tables'][table] = {'entries': len(entries), 'loaded': ok}
        if not ok:
            result['tables'][table]['error'] = msg
            log('geoblock: unable to load table %s: %s' % (table, msg), syslog.LOG_ERR)
    # empty tables of lists that were disabled or removed
    for table in pf_tables():
        if table.startswith(TABLE_PREFIX) and table not in wanted:
            pf_table_flush(table)
    write_atomic(os.path.join(DB_DIR, 'tables.json'), json.dumps(
        {'updated': time.time(), 'source': settings.source, 'tables': result['tables']}
    ))
    return result


# --------------------------------------------------------------------------- statistics

def stats_db():
    os.makedirs(DB_DIR, exist_ok=True)
    con = sqlite3.connect(os.path.join(DB_DIR, 'stats.db'))
    con.execute(
        'CREATE TABLE IF NOT EXISTS hits ('
        ' hour INTEGER, iface TEXT, action TEXT, cc TEXT, cnt INTEGER,'
        ' PRIMARY KEY (hour, iface, action, cc))'
    )
    return con


RFC3164 = re.compile(r'filterlog[^:]*:')


def parse_filterlog_line(line):
    """ returns (timestamp, iface, action, direction, src) or None """
    if 'filterlog' not in line:
        return None
    if not line.startswith('<'):
        # legacy rfc3164 format, no year in the timestamp: count it as "now"
        m = RFC3164.search(line)
        if not m:
            return None
        csv = line[m.end():].strip()
        ts = None
    else:
        parts = line.split()
        if len(parts) < 3:
            return None
        csv = parts[-1]
        try:
            ts = time.mktime(time.strptime(parts[1][:19], '%Y-%m-%dT%H:%M:%S'))
        except ValueError:
            ts = None
    fields = csv.split(',')
    if len(fields) < 10:
        return None
    action, direction, ipver = fields[6], fields[7], fields[8]
    if ipver == '4' and len(fields) > 18:
        src = fields[18]
    elif ipver == '6' and len(fields) > 15:
        src = fields[15]
    else:
        return None
    return ts, fields[4], action, direction, src


def log_files():
    return sorted(glob.glob(os.path.join(FILTER_LOG_DIR, 'filter_*.log')))


def cmd_collect(settings):
    if not settings.stats_enabled:
        return {'collected': 0, 'message': 'statistics disabled'}
    state_file = os.path.join(DB_DIR, 'collect_state.json')
    state = read_json(state_file, {})
    files = log_files()
    if not files:
        return {'collected': 0, 'message': 'no filter logs found'}
    lookup = Lookup(settings.source)
    if state.get('file') in files:
        todo = files[files.index(state['file']):]
    else:
        todo = files[-1:]
        state = {}
    counters = {}
    lines = 0
    now = time.time()
    for filename in todo:
        offset = state.get('offset', 0) if filename == state.get('file') else 0
        try:
            st = os.stat(filename)
        except OSError:
            continue
        if filename == state.get('file') and st.st_ino != state.get('inode'):
            offset = 0
        if offset > st.st_size:
            offset = 0
        with open(filename, 'rb') as f_in:
            f_in.seek(offset)
            for raw in f_in:
                if not raw.endswith(b'\n'):
                    break  # incomplete line, read it next time
                offset += len(raw)
                rec = parse_filterlog_line(raw.decode('utf-8', errors='ignore'))
                if rec is None:
                    continue
                ts, iface, action, direction, src = rec
                if direction != 'in' or action not in ('pass', 'block'):
                    continue
                cc = lookup.country(src)
                if cc is None:
                    continue  # private / non global address
                hour = int((ts or now) // 3600 * 3600)
                key = (hour, iface, action, cc)
                counters[key] = counters.get(key, 0) + 1
                lines += 1
        state = {'file': filename, 'inode': st.st_ino, 'offset': offset}
    con = stats_db()
    with con:
        con.executemany(
            'INSERT INTO hits (hour, iface, action, cc, cnt) VALUES (?, ?, ?, ?, ?) '
            'ON CONFLICT(hour, iface, action, cc) DO UPDATE SET cnt = cnt + excluded.cnt',
            [k + (v,) for k, v in counters.items()]
        )
        con.execute('DELETE FROM hits WHERE hour < ?', (int(now - settings.stats_retention * 86400),))
    con.close()
    write_atomic(state_file, json.dumps(state))
    return {'collected': lines}


def cmd_stats(hours, interfaces, action):
    con = stats_db()
    since = int(time.time() - hours * 3600) // 3600 * 3600
    sql = 'SELECT cc, action, SUM(cnt) FROM hits WHERE hour >= ?'
    params = [since]
    if interfaces:
        sql += ' AND iface IN (%s)' % ','.join('?' * len(interfaces))
        params.extend(interfaces)
    if action in ('pass', 'block'):
        sql += ' AND action = ?'
        params.append(action)
    sql += ' GROUP BY cc, action'
    countries = {}
    totals = {'pass': 0, 'block': 0}
    for cc, act, cnt in con.execute(sql, params):
        countries.setdefault(cc, {'pass': 0, 'block': 0})[act] = cnt
        totals[act] += cnt
    ifaces = [x[0] for x in con.execute('SELECT DISTINCT iface FROM hits')]
    con.close()
    return {'since': since, 'hours': hours, 'countries': countries, 'totals': totals, 'interfaces': ifaces}


# --------------------------------------------------------------------------- status

def cmd_status(settings):
    state = read_json(os.path.join(DB_DIR, 'update_state.json'), {})
    tables = read_json(os.path.join(DB_DIR, 'tables.json'), {})
    src_state = state.get(settings.source, {})
    data = CountryData(settings.source)
    result = {
        'enabled': settings.enabled,
        'source': settings.source,
        'data_available': data.available(),
        'countries_v4': len(data.countries('IPv4')),
        'countries_v6': len(data.countries('IPv6')),
        'last_success': src_state.get('last_success'),
        'last_attempt': src_state.get('last_attempt'),
        'error': src_state.get('error'),
        'tables': tables.get('tables', {}),
        'tables_updated': tables.get('updated'),
        'min_interval_hours': MIN_INTERVAL // 3600,
        'update_interval_hours': settings.update_interval // 3600,
    }
    if settings.source in SOURCES and src_state.get('last_success'):
        result['next_update'] = src_state['last_success'] + settings.update_interval
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['update', 'load', 'collect', 'stats', 'status', 'lookup', 'reconfigure'])
    parser.add_argument('args', nargs='*')
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--hours', type=int, default=24)
    parser.add_argument('--interfaces', default='')
    parser.add_argument('--action', default='all')
    opts = parser.parse_args()
    syslog.openlog('geoblock', facility=syslog.LOG_LOCAL4)
    settings = Settings()

    if not settings.enabled and opts.command in ('update', 'collect'):
        # scheduled jobs: nothing to do while the plugin is disabled
        print(json.dumps({'message': 'disabled'}))
        return
    if opts.command in ('update', 'load', 'reconfigure'):
        with Lock('update'):
            result = {}
            if opts.command in ('update', 'reconfigure'):
                result['update'] = cmd_update(settings, force=opts.force)
            if opts.command in ('load', 'reconfigure') or result['update'].get('downloaded'):
                result['load'] = cmd_load(settings)
    elif opts.command == 'collect':
        with Lock('collect'):
            result = cmd_collect(settings)
    elif opts.command == 'stats':
        hours = min(max(opts.hours, 1), 24 * 365)
        interfaces = [x for x in opts.interfaces.split(',') if x and x != 'all']
        result = cmd_stats(hours, interfaces, opts.action)
    elif opts.command == 'status':
        result = cmd_status(settings)
    else:
        result = {'address': (opts.args or [''])[0], 'country': Lookup(settings.source).country((opts.args or [''])[0])}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
