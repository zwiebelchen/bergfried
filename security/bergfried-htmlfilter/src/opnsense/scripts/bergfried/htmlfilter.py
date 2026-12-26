#!/usr/local/bin/python3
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

    HTML filter (os-bergfried-htmlfilter): download the filter lists and
    write the settings of bergfried-icapd, which applies them on its own.

        htmlfilter.py apply    write settings, download missing lists
        htmlfilter.py update   refresh the lists (cron, daily)
        htmlfilter.py inspect  start, reload or stop the second Suricata
        htmlfilter.py status   state for the settings page

    Rules for list sources (as in os-bergfried-webfilter): at most one
    download per 24 hours, after a failure the next attempt after 1 hour,
    If-Modified-Since is sent, only lists in use are downloaded.
"""
import hashlib
import json
import os
import pwd
import re
import secrets
import subprocess
import sys
import syslog
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.events import load_users  # noqa: E402

CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
ICAPD = os.environ.get('BERGFRIED_ICAPD', '/usr/local/sbin/bergfried-icapd')
import sandbox

SETTINGS = os.environ.get('BERGFRIED_HTML_SETTINGS', '/usr/local/etc/bergfried/htmlfilter.json')
# own directory: bergfried-icapd runs as nobody and can not read /var/db/bergfried
STATE_DIR = os.environ.get('BERGFRIED_HTML_STATE', '/var/db/bergfried-htmlfilter')
CLOUD = os.environ.get('BERGFRIED_CLOUD', '/usr/local/opnsense/data/bergfried/htmlfilter/cloud.json')
BRANDS = os.environ.get('BERGFRIED_HTML_BRANDS', '/usr/local/opnsense/data/bergfried/htmlfilter/brands.json')
CATALOG = os.environ.get('BERGFRIED_HTML_LISTS', '/usr/local/opnsense/data/bergfried/htmlfilter/lists.json')
TLS_STATUS = os.environ.get('BERGFRIED_TLS_STATUS', '/var/db/bergfried/tls_status.json')
SOURCES_ACL = os.environ.get('BERGFRIED_TLS_SOURCES', '/usr/local/etc/squid/bergfried_src.acl')
PIDFILE = '/var/run/bergfried_icapd.pid'
# intrusion prevention for decrypted traffic, see lib/backends/inspection.py
INSPECTION = os.environ.get('BERGFRIED_INSPECTION', '/var/db/bergfried/inspection')
INSPECTION_PIDFILE = '/var/run/bergfried_inspection.pid'
INSPECTION_RC = '/usr/local/etc/rc.d/bergfried_inspection'
DEVICE, OUTPUT = '/dev/tap3301', '/dev/tap3302'
# the only list whose rules may answer questions about cookies
ANSWERS = 'ublock-cookies'
LISTEN = '127.0.0.1:1345'
USER = 'nobody'
USER_AGENT = 'OPNsense-bergfried-htmlfilter/0.2'
MIN_INTERVAL = 24 * 3600
RETRY_AFTER_FAILURE = 3600
TIMEOUT = 60
MAX_SIZE = 30 * 1024 * 1024
MIN_RULES = 20


def _read_json(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _public_directory(path):
    """ bergfried-icapd runs as nobody, configd starts us with umask 027 """
    os.makedirs(path, exist_ok=True)
    if path.startswith(STATE_DIR) and os.stat(path).st_mode & 0o055 != 0o055:
        os.chmod(path, 0o755)


def _write_changed(filename, content):
    """ replace the file only when its content changes, bergfried-icapd watches the time """
    try:
        with open(filename) as handle:
            if handle.read() == content:
                return False
    except (OSError, ValueError):
        pass
    _public_directory(os.path.dirname(filename))
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, filename)
    return True


def _csv(value):
    return [x.strip() for x in (value or '').split(',') if x.strip()]


def dlp_settings(filename=None):
    """ Data loss prevention. Read here and not by a template: the words themselves can be confidential. """
    try:
        node = ET.parse(filename or CONFIG).getroot().find('./OPNsense/BergfriedDlp')
    except (OSError, ET.ParseError):
        node = None
    result = {'enabled': node is not None and node.findtext('enabled') == '1', 'limit': 20, 'rules': []}
    if node is None:
        return result
    result['limit'] = int(node.findtext('limit') or 20)
    documents = {x.get('uuid'): {'name': x.findtext('name') or '', 'print': x.findtext('print') or ''} for x in node.findall('./documents/document')}
    for item in node.findall('./rules/rule'):
        if item.findtext('enabled') != '1':
            continue
        lines = {x: [y.strip() for y in (item.findtext(x) or '').splitlines() if y.strip()] for x in ('words', 'patterns')}
        result['rules'].append({
            'id': item.get('uuid') or '', 'users': _csv(item.findtext('users')), 'users_exempt': _csv(item.findtext('users_exempt')),
            'name': item.findtext('name') or '', 'block': item.findtext('action') == 'block', 'kinds': _csv(item.findtext('kinds')),
            'count': int(item.findtext('count') or 1), 'words': lines['words'], 'patterns': lines['patterns'],
            'documents': [documents[x] for x in _csv(item.findtext('documents')) if x in documents], 'share': int(item.findtext('share') or 10),
            'clients': _csv(item.findtext('clients')), 'clients_exempt': _csv(item.findtext('clients_exempt')),
            'allowed': [x.lower().lstrip('*.').rstrip('.') for x in _csv(item.findtext('allowed'))]})
    return result


def cloud_settings(raw):
    """ rules for cloud services, the page Cloud services; "unapproved" and the kinds become names of services """
    result = {'enabled': raw.get('enabled') == '1', 'approved': _csv(raw.get('approved')), 'min': int(raw.get('min_kb') or 256) << 10, 'rules': []}
    services = cloud_catalog()['services']
    items = (raw.get('rules') or {}).get('rule') or []
    for item in sorted((x for x in (items if isinstance(items, list) else [items]) if x.get('enabled', '1') == '1'), key=lambda x: int(x.get('sequence') or 100)):
        chosen = _csv(item.get('services'))
        users = _csv(item.get('users'))
        result['rules'].append({
            'id': item.get('@uuid') or '', 'name': item.get('name') or '', 'upload': item.get('activity', 'upload') != 'use', 'action': item.get('action') or 'report',
            'limit': int(item.get('limit_mb') or 0) << 20, 'networks': _addresses(item.get('users')), 'users': len(users) > len(_addresses(item.get('users'))),
            'services': [k for k, x in services.items() if k in chosen or 'all' in chosen or 'kind_' + x['kind'] in chosen or 'unapproved' in chosen and k not in result['approved']]})
    return result


def cloud_catalog():
    return _read_json(CLOUD) or {'kinds': {}, 'services': {}}


def _addresses(text):
    return [x for x in _csv(text) if not x.startswith(('user:', 'group:', 'device:'))]


def own_brands(text):
    """ "Example Ltd = example.com, example.org", one per line  :return: [[name, [domains]]] """
    result = []
    for line in (text or '').splitlines():
        name, _, domains = line.partition('=')
        domains = [x.strip().lower().lstrip('*.').rstrip('.') for x in re.split(r'[,\s]+', domains) if '.' in x]
        if len(name.strip()) > 1 and domains:
            result.append([name.strip(), domains])
    return result


def load_settings(filename=None):
    data = _read_json(filename or SETTINGS)
    raw = data.get('htmlfilter') or {}
    return {
        'enabled': raw.get('enabled') == '1',
        'ads': raw.get('ads', '1') == '1',
        'ads_lists': _csv(raw.get('ads_lists')),
        'cookies': raw.get('cookies', '1') == '1',
        'annoyances': _csv(raw.get('annoyances')),
        'answers': raw.get('answers') == '1',
        # networks and addresses; users, groups and devices arrive through dlp_users.json
        'clients': _addresses(raw.get('clients')),
        'clients_exempt': _addresses(raw.get('clients_exempt')),
        'answer_clients': _addresses(raw.get('answer_clients')),
        # only with the confirmation of the administrator, and never for whole networks
        'age': raw.get('age_answers') == '1' and raw.get('age_ack') == '1' and bool(_csv(raw.get('age_clients'))),
        'age_limit': int(raw['age_limit']) if raw.get('age_limit') in ('16', '18', '21') else 18,
        'age_clients': [x for x in _addresses(raw.get('age_clients')) if '/' not in x],
        'followed': [k for k in ('clients', 'answer_clients', 'channel_clients') if len(_csv(raw.get(k))) > len(_addresses(raw.get(k)))],
        'own_lists': [x for x in (raw.get('own_lists') or '').split() if re.match(r'^https://[^\s"\'<>]+$', x)],
        'youtube': raw.get('youtube') == '1',
        'channels_mode': raw.get('channels_mode') if raw.get('channels_mode') in ('allow', 'block') else '',
        'channels': (raw.get('channels') or '').split(),
        'channel_clients': _addresses(raw.get('channel_clients')),
        'ips': raw.get('ips') == '1',
        'dlp': dlp_settings(),
        'cloud': cloud_settings(data.get('cloud') or {}),
        'files': sandbox.load_settings(),
        'dlp_required': 'data' in _csv(data.get('fail_closed')),
        # page TLS inspection: is traffic blocked when this protection fails?
        'ips_required': 'attacks' in _csv(data.get('fail_closed')),
        # the malware scan of the web proxy, when its failure must not stop the traffic
        'scan': data.get('scan') or '',
        'phishing': raw.get('phishing') if raw.get('phishing') in ('off', 'warn', 'block') else 'report',
        'phishing_own': own_brands(raw.get('phishing_own')),
        'exempt': [x.lower().lstrip('*.').rstrip('.') for x in _csv(raw.get('exempt'))],
        'rules': [x.strip() for x in (raw.get('rules') or '').splitlines() if x.strip()],
    }


def own_key(url):
    return 'own-%s' % hashlib.sha256(url.encode()).hexdigest()[:12]


def used_lists(settings):
    """ {list: apply its rules?}, False: only the rules for YouTube are needed """
    result = {}
    if settings['ads']:
        result.update({x: True for x in settings['ads_lists']})
    if settings['cookies']:
        result.update({'cookies': True, 'ublock-cookies': True})
    if settings['answers']:
        result.setdefault(ANSWERS, False)
    result.update({x: True for x in settings['annoyances']})
    result.update({own_key(x): True for x in settings['own_lists']})
    if settings['youtube']:
        result.setdefault('ublock', False)
    return result


def fetch(url, last_modified=None):
    """ :return: (text or None when unchanged, last_modified) """
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    if last_modified:
        request.add_header('If-Modified-Since', last_modified)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            data = response.read(MAX_SIZE + 1)
            if len(data) > MAX_SIZE:
                raise ValueError('list too large')
            return data.decode('utf-8', 'replace'), response.headers.get('Last-Modified')
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, last_modified
        raise


class Lists:
    def __init__(self, state_dir=None, catalog=None):
        self.base = os.path.join(state_dir or STATE_DIR, 'lists')
        self.meta_file = os.path.join(self.base, 'meta.json')
        self.catalog = _read_json(catalog or CATALOG)
        self.meta = _read_json(self.meta_file)

    def add_own(self, settings):
        """ lists the administrator entered himself """
        for url in settings['own_lists']:
            self.catalog[own_key(url)] = {'name': url.split('://', 1)[1][:80], 'urls': [url]}
        return self

    def path(self, key):
        return os.path.join(self.base, '%s.txt' % key)

    def available(self, key):
        return os.path.isfile(self.path(key))

    def due(self, key, now=None):
        now = now or time.time()
        meta = self.meta.get(key, {})
        if meta.get('error') and now - meta.get('last_attempt', 0) < RETRY_AFTER_FAILURE:
            return False
        return not self.available(key) or now - meta.get('last_success', 0) >= MIN_INTERVAL

    def _load(self, url, files, depth=0):
        """ text of a list including "!#include" parts from the same directory """
        if url in files:
            return ''
        cache = os.path.join(self.base, 'raw', hashlib.sha256(url.encode()).hexdigest()[:24])
        info = _read_json(cache + '.json')
        text, modified = fetch(url, info.get('last_modified') if os.path.isfile(cache) else None)
        if text is None:
            with open(cache) as handle:
                text = handle.read()
        else:
            _write_changed(cache, text)
            _write_changed(cache + '.json', json.dumps({'url': url, 'last_modified': modified}))
        files.add(url)
        result = []
        for line in text.splitlines():
            match = re.match(r'^!#include\s+([A-Za-z0-9_-][A-Za-z0-9_.-]*)\s*$', line)
            if match and depth < 3:
                line = self._load(urllib.parse.urljoin(url, match.group(1)), files, depth + 1)
            result.append(line)
        return '\n'.join(result)

    def refresh(self, key):
        """ :return: True when the content changed """
        if key not in self.catalog or not self.due(key):
            return False
        meta = self.meta.setdefault(key, {})
        meta['last_attempt'] = time.time()
        changed = False
        try:
            files = set()
            text = '\n'.join(self._load(url, files) for url in self.catalog[key]['urls']) + '\n'
            count = sum(1 for x in text.splitlines() if x.strip() and x[0] not in '![')
            if count < (1 if key.startswith('own-') else MIN_RULES) or text.lstrip().lower().startswith(('<!doctype', '<html')):
                raise ValueError('not a filter list')
            changed = _write_changed(self.path(key), text)
            meta.update(last_success=time.time(), error=None, count=count)
            syslog.syslog(syslog.LOG_NOTICE, 'bergfried: HTML filter list %s %s (%d rules)' % (
                key, 'updated' if changed else 'unchanged', count))
        except Exception as exc:
            meta['error'] = str(exc)
            syslog.syslog(syslog.LOG_ERR, 'bergfried: HTML filter list %s download failed (%s)' % (key, exc))
        _write_changed(self.meta_file, json.dumps(self.meta))
        return changed


def url_rules_file():
    """ written by lib/backends/url.py from the security policies """
    return os.path.join(STATE_DIR, 'url_rules.json')


def token():
    """ random path of the style sheets, kept for this firewall """
    filename = os.path.join(STATE_DIR, 'token')
    try:
        with open(filename) as handle:
            value = handle.read().strip()
        if re.match(r'^[a-z0-9]{8,32}$', value):
            return value
    except OSError:
        pass
    value = secrets.token_hex(6)
    _write_changed(filename, value + '\n')
    return value


def _ips_required(settings):
    """ without a rule nothing is inspected and nothing can fail """
    return settings['ips'] and settings['ips_required'] and bool(_read_json(os.path.join(INSPECTION, 'state.json')).get('rules'))


def dlp_users_file():
    """ written by lib/backends/dlp.py at every logon """
    return os.path.join(STATE_DIR, 'dlp_users.json')


def write_dlp(settings, stats):
    """ :return: file for bergfried-icapd, readable for nobody else """
    filename = os.path.join(STATE_DIR, 'dlp.json')
    dlp = settings['dlp']
    if not dlp['enabled']:
        if os.path.exists(filename):
            os.remove(filename)
        return ''
    # who is meant stands in the other file, here only that somebody is
    rules = [dict(x, users=bool(x['users']), users_exempt=bool(x['users_exempt'])) for x in dlp['rules']]
    content = json.dumps({'rules': rules, 'limit': dlp['limit'] << 20, 'required': settings['dlp_required'],
                          'events': os.path.join(stats, 'dlp_events.jsonl')})
    try:
        with open(filename) as handle:
            if handle.read() == content:
                return filename
    except (OSError, ValueError):
        pass
    tmp = filename + '.tmp'
    if os.path.exists(tmp):
        os.remove(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as handle:
        handle.write(content)
    if os.geteuid() == 0:
        os.chown(tmp, pwd.getpwnam(USER).pw_uid, -1)
    os.replace(tmp, filename)
    return filename


def files_folder(settings):
    """ copies of downloads for the sandbox, only the service and root can look into the folder """
    files, folder = settings['files'], sandbox.folder()
    if not files['enabled'] or sandbox.problem(files):
        return {}
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if os.geteuid() == 0:
        os.chown(folder, pwd.getpwnam(USER).pw_uid, -1)
        os.chmod(folder, 0o700)
    return {'folder': folder, 'kinds': files['kinds'], 'limit': files['max_mb'] << 20, 'skip': files['skip'],
            'wait': [x for x in files['wait'] if x in files['kinds']], 'wait_all': files['wait_all'], 'patience': files['patience'] * 60, 'late': files['late'], 'results': sandbox.results_file()}


def write_cloud(settings, stats):
    cloud = settings['cloud']
    filename = os.path.join(STATE_DIR, 'cloud.json')
    if not cloud['enabled']:
        return ''
    _write_changed(filename, json.dumps({
        'domains': {x: k for k, v in cloud_catalog()['services'].items() for x in v['domains']}, 'rules': cloud['rules'], 'min': cloud['min'],
        'events': os.path.join(stats, 'cloud_events.jsonl'), 'usage': os.path.join(stats, 'cloud_usage.json')}, indent=1))
    return filename


def cloud_status(settings, days=30, is_running=None, now=None, names=None):
    """ which services are used, by whom, and how much was uploaded; clients that are not decrypted are only known from the DNS """
    now, cloud, catalog = now or time.time(), settings['cloud'], cloud_catalog()
    problems, notes = [], []
    if cloud['enabled']:
        if not _read_json(TLS_STATUS).get('active'):
            problems.append('TLS inspection is not active: without it uploads can not be seen')
        if not (running() if is_running is None else is_running):
            problems.append('the service (bergfried-icapd) does not run')
        elif (_read_json(os.path.join(STATE_DIR, 'stats', 'stats.json')).get('cloud') or {}).get('rules', len(cloud['rules'])) != len(cloud['rules']):
            notes.append('the service has other rules than the settings: press Apply, or wait for some seconds')
        members = _read_json(dlp_users_file())
        for rule in cloud['rules']:
            if rule['users']:
                notes += ['%s: %s' % (rule['name'], x) for x in (members.get('cloud:' + rule['id']) or {'notes': ['the users are not known yet: press Apply']})['notes']]
    users = load_users()
    rows = {}

    def entry(service, client):
        row = rows.setdefault(service, {'requests': 0, 'uploads': 0, 'bytes': 0, 'blocked': 0, 'last': 0, 'clients': {}})
        return row, row['clients'].setdefault(client, {'client': client, 'user': (users.get(client) or {}).get('user') or '', 'uploads': 0, 'bytes': 0, 'blocked': 0, 'last': 0, 'dns': True})
    for day, services in _read_json(os.path.join(STATE_DIR, 'stats', 'cloud_usage.json')).items():
        if not day.isdigit() or int(day) * 86400 < now - days * 86400:
            continue
        for service, clients in services.items():
            for client, used in clients.items():
                row, mine = entry(service, client)
                mine['dns'] = False
                for x in (row, mine):
                    for key in ('uploads', 'bytes', 'blocked'):
                        x[key] += used.get(key, 0)
                    x['last'] = max(x['last'], used.get('last', 0))
                row['requests'] += used.get('requests', 0)
    table = {x: k for k, v in catalog['services'].items() for x in v['domains'] if '/' not in x}
    for name, client, last in (dns_names(days) if names is None else names):
        parts = name.lower().rstrip('.').split('.')
        service = next((table[x] for x in ('.'.join(parts[i:]) for i in range(len(parts) - 1)) if x in table), None)
        if service:
            for x in entry(service, client):
                x['last'] = max(x['last'], int(last))
    return {'enabled': cloud['enabled'], 'active': cloud['enabled'] and not problems, 'problems': problems, 'notes': notes, 'days': days, 'services': [
        dict(rows[k], id=k, name=catalog['services'][k]['name'], kind=catalog['kinds'].get(catalog['services'][k]['kind'], ''), approved=k in cloud['approved'],
             client_count=len(rows[k]['clients']), clients=sorted(rows[k]['clients'].values(), key=lambda x: (-x['bytes'], -x['last']))[:50])
        for k in sorted((x for x in rows if x in catalog['services']), key=lambda x: (-rows[x]['bytes'], -len(rows[x]['clients']), x))]}


def dns_names(days):
    """ :return: [(name, client, time)] from the reports of Unbound, when they are switched on """
    try:
        from lib.report import UNBOUND_DB, _connection, _rows
        if not os.path.isfile(UNBOUND_DB):
            return []
        with _connection(UNBOUND_DB) as db:
            if db.connection is None:
                return []
            return [(str(x['domain'] or ''), x['client'], x['last']) for x in _rows(
                db.connection, "SELECT domain, client, MAX(time) AS last FROM query WHERE time >= ? AND client NOT IN ('127.0.0.1', '::1') GROUP BY domain, client", [int(time.time()) - days * 86400])]
    except Exception as exc:
        print('names of the DNS: %s' % exc, file=sys.stderr)
        return []


def fingerprint(name):
    """ of a document that Api/DlpController.php has put into /tmp, read without rights and then deleted """
    match = re.match(r'^/tmp/bergfried_dlp_[A-Za-z0-9]+$', name)
    if not match:
        return {'error': 'unexpected file'}
    try:
        with open(name, 'rb') as handle:
            data = handle.read()
    except OSError as exc:
        return {'error': str(exc)}
    finally:
        if os.path.exists(name):
            os.remove(name)
    as_user = {'user': USER} if os.geteuid() == 0 else {}
    try:
        out = subprocess.run([ICAPD, '-fingerprint'], input=data, capture_output=True, timeout=60, **as_user).stdout
        return json.loads(out)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {'error': 'the document can not be read (%s)' % exc}


def dlp_status(settings, is_running=None):
    dlp = settings['dlp']
    problems, notes = [], []
    seen = _read_json(os.path.join(STATE_DIR, 'stats', 'stats.json')).get('dlp') or {} if dlp['enabled'] else {}
    if dlp['enabled']:
        if not _read_json(TLS_STATUS).get('active'):
            problems.append('TLS inspection is not active: without it no upload can be seen')
        if not dlp['rules']:
            problems.append('no rule is switched on')
        if not (running() if is_running is None else is_running):
            problems.append('the service (bergfried-icapd) does not run')
        elif dlp['rules'] and seen and not seen.get('rules'):
            problems.append('the service has no rules: press Apply')
        members = _read_json(dlp_users_file())
        for rule in dlp['rules']:
            if rule['users'] or rule['users_exempt']:
                notes += ['%s: %s' % (rule['name'], x) for x in (members.get(rule['id']) or {'notes': ['the users are not known yet: press Apply']})['notes']]
    rows = []
    # who is logged on there now, the event log knows who it was then
    users = load_users()
    try:
        with open(os.path.join(STATE_DIR, 'stats', 'dlp_events.jsonl'), errors='replace') as handle:
            for line in handle.readlines()[-100:]:
                try:
                    item = json.loads(line)
                    rows.append(dict(item, user=(users.get(item.get('src')) or {}).get('user') or ''))
                except ValueError:
                    continue
    except OSError:
        pass
    return {'enabled': dlp['enabled'], 'active': dlp['enabled'] and not problems, 'problems': problems, 'notes': notes, 'stats': seen, 'hits': rows[::-1]}


def service_wanted(settings):
    return settings['enabled'] or settings['ips'] or settings['dlp']['enabled'] or settings['cloud']['enabled'] or settings['files']['enabled'] or bool(settings['scan'])


def apply(settings, lists=None):
    lists = (lists or Lists()).add_own(settings)
    _public_directory(STATE_DIR)
    stats = os.path.join(STATE_DIR, 'stats')
    _public_directory(stats)
    # also folders of earlier versions, nothing may be due for a download now
    _public_directory(lists.base)
    if os.geteuid() == 0:
        try:
            os.chown(stats, pwd.getpwnam(USER).pw_uid, -1)
        except KeyError:
            pass
    if settings['ips'] and os.path.isfile(INSPECTION_RC):
        subprocess.run([INSPECTION_RC, 'oneinterface'], capture_output=True)
    if service_wanted(settings):
        # the Squid include refers to this list of os-bergfried-tls, Squid does not start without it
        if not os.path.exists(SOURCES_ACL) and os.path.isdir(os.path.dirname(SOURCES_ACL)):
            _write_changed(SOURCES_ACL, '0.0.0.0/32\n')
    if settings['enabled']:
        for key in used_lists(settings):
            lists.refresh(key)
    config = {
        'listen': LISTEN,
        'token': token(),
        'lists': [{'path': lists.path(key), 'hide': active, 'block': active, 'answer': settings['answers'] and key == ANSWERS}
                  for key, active in used_lists(settings).items() if lists.available(key)],
        'rules': settings['rules'],
        'exempt': settings['exempt'],
        'phishing': {'mode': settings['phishing'], 'catalog': BRANDS, 'own': settings['phishing_own']} if settings['enabled'] else {},
        'youtube': settings['youtube'],
        'channels_mode': settings['channels_mode'],
        'channels': settings['channels'],
        'channel_clients': settings['channel_clients'],
        'clients': settings['clients'],
        'clients_exempt': settings['clients_exempt'],
        'answer_clients': settings['answer_clients'],
        'followed': settings['followed'],
        'age': settings['age'],
        'age_limit': settings['age_limit'],
        'age_clients': settings['age_clients'],
        'ips_required': _ips_required(settings),
        'scan': settings['scan'],
        'stats': os.path.join(stats, 'stats.json'),
        'url_rules': url_rules_file(),
        'url_events': os.path.join(stats, 'url_events.jsonl'),
        'dlp': write_dlp(settings, stats),
        'cloud': write_cloud(settings, stats),
        'files': files_folder(settings),
        'dlp_users': dlp_users_file(),
        'mirror': {
            'device': DEVICE,
            'output': OUTPUT,
            'socket': os.path.join(stats, 'alerts.sock'),
            'events': os.path.join(stats, 'ips_events.jsonl'),
        } if settings['ips'] else {},
    }
    return _write_changed(os.path.join(STATE_DIR, 'icapd.json'), json.dumps(config, indent=2))


def _changed_since(filename, other):
    try:
        return os.stat(filename).st_mtime > os.stat(other).st_mtime
    except OSError:
        return False


def upgrade(settings, run=subprocess.run):
    """ after the installation of a new version: the running services still use the old one """
    if not service_wanted(settings) or not os.path.exists(os.path.join(STATE_DIR, 'icapd.json')):
        return 'nothing to do'
    apply(settings)
    if settings['ips']:
        run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bergfried.py'), 'compile'], capture_output=True)
    if running():
        run(['/usr/local/etc/rc.d/bergfried_icapd', 'onerestart'], capture_output=True)
    return inspect(settings)


def inspect(settings, run=subprocess.run, repair=False):
    """ the rules come from the compiler; without any there is nothing to do for Suricata """
    def service(command):
        return run([INSPECTION_RC, command], capture_output=True, text=True).returncode == 0
    active = settings['ips'] and _read_json(os.path.join(INSPECTION, 'state.json')).get('rules')
    # the number of rules may have changed since apply()
    filename = os.path.join(STATE_DIR, 'icapd.json')
    config = _read_json(filename)
    if config and config.get('ips_required') != _ips_required(settings):
        _write_changed(filename, json.dumps(dict(config, ips_required=_ips_required(settings)), indent=2))
    if not active:
        if running(INSPECTION_PIDFILE):
            service('onestop')
        return 'stopped'
    # it runs, but does not answer (lib/health.py), or its settings are new: only rules can be reloaded
    if running(INSPECTION_PIDFILE) and (repair or _changed_since(os.path.join(INSPECTION, 'suricata.yaml'), INSPECTION_PIDFILE)):
        return 'restarted' if service('onerestart') else 'restart failed'
    if running(INSPECTION_PIDFILE):
        return 'reloaded' if service('onereload') else 'reload failed'
    return 'started' if service('start') else 'start failed'


def running(pidfile=PIDFILE):
    try:
        with open(pidfile) as handle:
            return subprocess.run(['/bin/pgrep', '-F', pidfile], capture_output=True).returncode == 0 if \
                handle.read().strip() else False
    except OSError:
        return False


def inspection_status(settings, is_running=None):
    """ intrusion prevention in decrypted traffic, shown on the page TLS inspection """
    if not settings['ips']:
        return {'enabled': False}
    state = _read_json(os.path.join(INSPECTION, 'state.json'))
    rules = state.get('rules', 0)
    seen = _read_json(os.path.join(STATE_DIR, 'stats', 'stats.json')).get('inspection') or {}
    problem = ''
    if not _read_json(TLS_STATUS).get('active'):
        problem = 'tls'
    elif not rules:
        problem = 'rules'
    elif not (running() and running(INSPECTION_PIDFILE) if is_running is None else is_running):
        problem = 'service'
    return {'enabled': True, 'active': not problem, 'problem': problem, 'rules': rules, 'blocking': state.get('blocking', 0),
            'alerts': seen.get('alerts', 0), 'blocked': seen.get('blocked', 0)}


def status(settings, lists=None, is_running=None):
    lists = (lists or Lists()).add_own(settings)
    problems = []
    notes = []
    if settings['enabled']:
        if not _read_json(TLS_STATUS).get('active'):
            problems.append('TLS inspection is not active: without it the filter does not see any page')
        if not (running() if is_running is None else is_running):
            problems.append('the filter service (bergfried-icapd) does not run')
        urls = sum(len(x.get('rules') or []) for x in _read_json(url_rules_file()).get('policies') or [])
        links = sum({x['list']: x.get('count') or 0 for x in _read_json(url_rules_file()).get('links') or []}.values())
        if links:
            notes.append('%d known malicious addresses are blocked' % links)
        if urls:
            notes.append('%d URL rules of the security policies are active' % urls)
        elif not used_lists(settings) and not settings['rules'] and not links and settings['phishing'] == 'off':
            notes.append('nothing selected, pages stay as they are')
        for key, item in sorted(_read_json(dlp_users_file()).items()):
            if key.startswith('html:'):
                notes += [x for x in item.get('notes') or [] if x not in notes]
    items = []
    for key in used_lists(settings):
        meta = lists.meta.get(key, {})
        items.append({
            'name': lists.catalog.get(key, {}).get('name', key),
            'rules': meta.get('count', 0),
            'updated': time.strftime('%Y-%m-%d %H:%M', time.localtime(meta['last_success']))
            if meta.get('last_success') else '',
            'error': meta.get('error') or '',
        })
        if settings['enabled'] and not lists.available(key):
            notes.append('list %s not downloaded yet (%s)' % (items[-1]['name'], meta.get('error') or 'retry later'))
    stats = _read_json(os.path.join(STATE_DIR, 'stats', 'stats.json')) if settings['enabled'] else {}
    if not problems and stats and any(lists.available(x) for x in used_lists(settings)) and \
            not stats.get('hide_rules') and not stats.get('block_rules'):
        problems.append('the filter service has no rules, it can not read the lists: press Apply')
    return {
        'enabled': settings['enabled'],
        'tls': bool(_read_json(TLS_STATUS).get('active')),
        'active': settings['enabled'] and not problems,
        'problems': problems,
        'notes': notes,
        'lists': items,
        'inspection': inspection_status(settings, is_running),
        'stats': stats,
    }


def main(argv):
    command = argv[1] if len(argv) > 1 else 'status'
    settings = load_settings()
    if command in ('apply', 'update'):
        changed = apply(settings)
        print('OK %s%s' % ('enabled' if settings['enabled'] else 'disabled', ', settings changed' if changed else ''))
        return 0
    if command in ('inspect', 'repair'):
        result = inspect(settings, repair=command == 'repair')
        print('%s %s' % ('ERROR' if 'failed' in result else 'OK', result))
        return 0
    if command == 'upgrade':
        print('OK %s' % upgrade(settings))
        return 0
    if command == 'dlp':
        print(json.dumps(dlp_status(settings)))
        return 0
    if command == 'cloud':
        print(json.dumps(cloud_status(settings)))
        return 0
    if command == 'fingerprint':
        print(json.dumps(fingerprint(argv[2] if len(argv) > 2 else '')))
        return 0
    if command == 'status':
        print(json.dumps(status(settings)))
        return 0
    print('ERROR unknown command %s' % command)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
