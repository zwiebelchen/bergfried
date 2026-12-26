#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Sandbox: downloads that bergfried-icapd has copied (contrib/src/files.rs) are
    run on an own CAPEv2 server. What it finds to be malware becomes an event and
    a signature of ClamAV, the next download of the same file is blocked.

        sandbox.py run      send new files, ask for results (cron, every minute)
        sandbox.py status   for the page Sandbox
        sandbox.py test     does the server answer?

    Files never go to a public service: they can be anything that somebody of
    this network has downloaded.
"""
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
STATE_DIR = os.environ.get('BERGFRIED_HTML_STATE', '/var/db/bergfried-htmlfilter')
CLAMAV_DIR = os.environ.get('BERGFRIED_CLAMAV_DIR', '/var/db/clamav')
CLAMDSCAN = '/usr/local/bin/clamdscan'
PUBLIC = ('capesandbox.com', 'virustotal.com', 'hybrid-analysis.com', 'any.run', 'joesandbox.com')
KEEP, MAX_KEEP = 90 * 86400, 5000
# after this time without an answer a file is given up
PATIENCE = 86400
PER_RUN = 8
RESULTS = {'clean': 'clean', 'malicious': 'malicious', 'unknown': 'none', 'error': 'none'}
# a file that was held back can be fetched for so long after its examination
HELD = 2 * 3600
FINISHED = ('clean', 'malicious', 'unknown', 'error')


def _csv(text):
    return [x.strip() for x in (text or '').split(',') if x.strip()]


def _read(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(filename, content, mode=0o644):
    tmp = filename + '.tmp'
    with open(tmp, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, filename)


def load_settings(filename=None):
    """ from the configuration itself: the token must not be in a file that others can read """
    try:
        node = ET.parse(filename or CONFIG).getroot().find('./OPNsense/BergfriedSandbox')
    except (OSError, ET.ParseError):
        node = None

    def text(name, default=''):
        value = node.findtext(name) if node is not None else None
        return default if value is None else value.strip()
    return {'enabled': text('enabled') == '1', 'url': text('url').rstrip('/'), 'token': text('token_secret'), 'verify': text('verify', '1') == '1',
            'kinds': _csv(text('kinds', 'program,office,archive')), 'max_mb': int(text('max_mb', '32') or 32), 'threshold': float(text('threshold', '7') or 7),
            'wait': _csv(text('wait')), 'wait_all': text('wait_all') == '1', 'patience': int(text('patience', '15') or 15), 'late': text('late', 'pass') != 'block',
            'block': text('block', '1') == '1', 'skip': [x.lower().lstrip('*.').rstrip('.') for x in _csv(text('skip'))]}


def folder():
    return os.path.join(STATE_DIR, 'files')


def results_file():
    return os.path.join(STATE_DIR, 'sandbox_results.json')


def publish(files):
    """ the results for bergfried-icapd, which holds files back until they are there """
    text = json.dumps({k: RESULTS[v['state']] for k, v in sorted(files.items()) if v['state'] in RESULTS})
    try:
        with open(results_file()) as handle:
            if handle.read() == text:
                return
    except (OSError, ValueError):
        pass
    _write(results_file(), text)


def tidy(settings, now):
    held = os.path.join(folder(), 'held')
    for name in os.listdir(held) if os.path.isdir(held) else []:
        path = os.path.join(held, name)
        try:
            if not settings['enabled'] or not settings['wait'] or now - os.lstat(path).st_mtime > HELD + settings['patience'] * 60:
                os.unlink(path)
        except OSError:
            pass


def problem(settings, resolve=socket.getaddrinfo):
    """ why nothing is sent to this address, '' when it is fine """
    parts = urllib.parse.urlsplit(settings['url'])
    host = (parts.hostname or '').lower()
    if parts.scheme not in ('http', 'https') or not host:
        return 'enter the address of your CAPEv2 server'
    if any(host == x or host.endswith('.' + x) for x in PUBLIC):
        return 'files of your network must not go to a public service, use a server of your own'
    if parts.scheme == 'http':
        try:
            addresses = {x[4][0].split('%')[0] for x in resolve(host, parts.port or 80, type=socket.SOCK_STREAM)}
        except OSError as exc:
            return 'the name of the server can not be resolved (%s)' % exc
        if not all(ipaddress.ip_address(x).is_private for x in addresses):
            return 'without https only a server in the own network is possible'
    return ''


class Refused(ValueError):
    """ the server works, but does not want this file """


class Cape:
    """ the REST API of CAPEv2 (/apiv2/) """
    def __init__(self, settings, timeout=60):
        self.settings, self.timeout = settings, timeout
        self.base = settings['url'] + ('' if settings['url'].endswith('/apiv2') else '/apiv2')
        self.context = ssl.create_default_context()
        if not settings['verify']:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE

    def ask(self, path, data=None, content_type=None):
        request = urllib.request.Request('%s/%s/' % (self.base, path), data=data, headers={'Accept': 'application/json'})
        if self.settings['token']:
            request.add_header('Authorization', 'Token %s' % self.settings['token'])
        if content_type:
            request.add_header('Content-Type', content_type)
        try:
            # a redirect could lead somewhere else, with the file and the token
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.context), NoRedirect(), urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=self.timeout) as answer:
                result = json.loads(answer.read(20 << 20))
        except urllib.error.HTTPError as exc:
            raise ValueError({401: 'the server refuses the token', 403: 'the server refuses the token', 404: 'the server has no API at this address',
                              429: 'too many requests, set the field Subscription of this user on the server to 600/m'}.get(exc.code, 'the server answers with %d' % exc.code))
        except ValueError:
            raise ValueError('the server does not answer like CAPEv2')
        if not isinstance(result, dict) or result.get('error') not in (False, [], None):
            raise Refused(str((result or {}).get('error_value') if isinstance(result, dict) else 'unexpected answer')[:200] or 'error')
        return result.get('data')

    def known(self, digest):
        """ tasks of a file that was examined before """
        return [x['id'] for x in self.ask('tasks/search/sha256/%s' % digest) or [] if x.get('status') == 'reported']

    def send(self, filename, name):
        border = uuid.uuid4().hex
        # the name decides about the program that opens it, but it must not end the header
        clean = re.sub(r'[^\w.() -]', '_', name)[:100] or 'download'
        with open(filename, 'rb') as handle:
            body = b''.join([('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\nContent-Type: application/octet-stream\r\n\r\n' % (border, clean)).encode(),
                             handle.read(), ('\r\n--%s--\r\n' % border).encode()])
        tasks = (self.ask('tasks/create/file', body, 'multipart/form-data; boundary=%s' % border) or {}).get('task_ids') or []
        if not tasks:
            raise Refused('the server takes no files of this kind')
        return tasks[:20]

    def result(self, tasks):
        """ None: not finished, otherwise (highest score or None, name of the malware) """
        states = [str(self.ask('tasks/status/%d' % int(x)) or '') for x in tasks]
        if any(x != 'reported' and not x.startswith('failed') for x in states):
            return None
        score, family = None, ''
        for task in [t for t, s in zip(tasks, states) if s == 'reported']:
            view = self.ask('tasks/view/%d' % int(task)) or {}
            if view.get('malscore') is None:
                continue
            value = float(view['malscore'])
            if score is None or value > score:
                score = value
                found = view.get('detections') or ''
                if isinstance(found, list):
                    found = next((x.get('family') for x in found if isinstance(x, dict) and x.get('family')), '')
                family = str(found)[:60]
        return score, family


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def digest_of(filename):
    digest = hashlib.sha256()
    with open(filename, 'rb') as handle:
        for data in iter(lambda: handle.read(1 << 20), b''):
            digest.update(data)
    return digest.hexdigest()


def collect(files, now):
    """ take the new copies in the folder: known ones are only noted, of the others the file stays until it was sent """
    try:
        names = sorted(os.listdir(folder()))
    except OSError:
        return
    for name in names:
        path = os.path.join(folder(), name)
        base, extension = os.path.splitext(name)
        try:
            age = now - os.lstat(path).st_mtime
            if extension == '.part' and age > 3600 or extension == '.json' and age > 3600 and not os.path.exists(path[:-5] + '.file'):
                os.unlink(path)
            if extension != '.file' or os.path.islink(path):
                continue
            about = _read(os.path.join(folder(), base + '.json'))
            digest = digest_of(path)
        except OSError:
            continue
        entry = files.get(digest)
        waits = os.path.join(folder(), digest + '.sample')
        if entry is None:
            entry = files[digest] = {'name': str(about.get('name') or 'download')[:120], 'kind': about.get('kind') or '', 'host': about.get('host') or '', 'first': now, 'state': 'waiting', 'clients': {}, 'size': os.path.getsize(path)}
            os.replace(path, waits)
        else:
            os.unlink(path)
        if about.get('src'):
            entry['clients'][about['src']] = about.get('time') or now
            entry['clients'] = dict(sorted(entry['clients'].items(), key=lambda x: -x[1])[:20])
        entry['last'] = now
        try:
            os.unlink(os.path.join(folder(), base + '.json'))
        except OSError:
            pass


def found(entry, digest, now, stats):
    """ one event for every client that has the file """
    with open(os.path.join(stats, 'sandbox_events.jsonl'), 'a') as handle:
        for client in entry['clients']:
            if client not in entry.get('told', []):
                handle.write(json.dumps({'time': now, 'src': client, 'host': entry['host'], 'name': entry['name'], 'family': entry.get('family') or '', 'score': entry.get('score'), 'sha256': digest}) + '\n')
    entry['told'] = sorted(entry['clients'])


def signatures(files, settings, run=subprocess.run):
    if not os.path.isdir(CLAMAV_DIR):
        return
    filename = os.path.join(CLAMAV_DIR, 'bergfried-sandbox.hsb')
    lines = ['%s:*:Sandbox.%s:73\n' % (k, re.sub(r'[^A-Za-z0-9]+', '_', v.get('family') or 'Malware').strip('_') or 'Malware') for k, v in sorted(files.items()) if v['state'] == 'malicious'] if settings['block'] and settings['enabled'] else []
    try:
        with open(filename) as handle:
            old = handle.read()
    except (OSError, ValueError):
        old = ''
    if ''.join(lines) == old:
        return
    if lines:
        _write(filename, ''.join(lines))
    else:
        os.unlink(filename)
    if os.path.exists(CLAMDSCAN):
        from lib import clamav
        clamav.reload()


def process(settings, now=None, server=None):
    now = now or time.time()
    state_file, stats = os.path.join(STATE_DIR, 'sandbox.json'), os.path.join(STATE_DIR, 'stats')
    state = _read(state_file)
    files = state.get('files') or {}
    if not settings['enabled']:
        tidy(settings, now)
        for name in os.listdir(folder()) if os.path.isdir(folder()) else []:
            if name != 'held':
                os.unlink(os.path.join(folder(), name))
        signatures(files, settings)
        return state
    collect(files, now)
    error = problem(settings)
    if not error:
        server = server or Cape(settings)
        asked = 0
        # what waits longest first, and never so much that the server refuses to answer
        for digest, entry in sorted(files.items(), key=lambda x: x[1].get('asked', x[1]['first'])):
            if entry['state'] in FINISHED or asked >= PER_RUN:
                continue
            asked += 1
            entry['asked'] = now
            sample = os.path.join(folder(), digest + '.sample')
            try:
                if entry['state'] == 'waiting':
                    entry['tasks'] = server.known(digest)
                    if not entry['tasks']:
                        if not os.path.exists(sample):
                            entry.update(state='error', note='the copy of the file is gone')
                            continue
                        entry['tasks'] = server.send(sample, entry['name'])
                    entry['state'] = 'running'
                    if os.path.exists(sample):
                        os.unlink(sample)
                result = server.result(entry['tasks'])
                if result is not None:
                    score, family = result
                    entry.update(score=score, family=family, done=now,
                                 state='unknown' if score is None else 'malicious' if score >= settings['threshold'] else 'clean')
            except Refused as exc:
                entry['tries'] = entry.get('tries', 0) + 1
                if entry['tries'] >= 3:
                    entry.update(state='error', note=str(exc))
            except (OSError, ValueError) as exc:
                error = str(exc)
                break
    for digest, entry in files.items():
        if entry['state'] not in FINISHED and now - entry['first'] > PATIENCE:
            entry.update(state='error', note='no result within a day')
        if entry['state'] == 'malicious' and set(entry['clients']) - set(entry.get('told', [])):
            found(entry, digest, now, stats)
    files = dict(sorted(((k, v) for k, v in files.items() if now - v.get('last', v['first']) < KEEP), key=lambda x: -x[1].get('last', 0))[:MAX_KEEP])
    for name in os.listdir(folder()) if os.path.isdir(folder()) else []:
        if name.endswith('.sample') and (files.get(name[:-7]) or {}).get('state') != 'waiting':
            os.unlink(os.path.join(folder(), name))
    state = {'files': files, 'error': error, 'updated': now}
    _write(state_file, json.dumps(state), 0o600)
    publish(files)
    tidy(settings, now)
    signatures(files, settings)
    return state


def status(settings):
    state = _read(os.path.join(STATE_DIR, 'sandbox.json'))
    users = _read('/var/db/bergfried/identity/sessions.json')
    files = state.get('files') or {}
    count = {}
    for x in files.values():
        count[x['state']] = count.get(x['state'], 0) + 1
    problems = []
    if settings['enabled']:
        problems = [x for x in (problem(settings) or state.get('error'),) if x]
        if not _read('/var/db/bergfried/tls_status.json').get('active'):
            problems.append('TLS inspection is not active: without it only downloads without encryption are seen')
    order = {'malicious': 0, 'waiting': 1, 'running': 1}
    rows = sorted(files.items(), key=lambda x: (order.get(x[1]['state'], 2), -x[1].get('last', 0)))[:200]
    return {'enabled': settings['enabled'], 'active': settings['enabled'] and not problems, 'problems': problems, 'count': count, 'files': [
        {'sha256': k, 'name': v['name'], 'host': v['host'], 'state': v['state'], 'score': v.get('score'), 'family': v.get('family') or '', 'note': v.get('note') or '', 'last': v.get('last'),
         'clients': [x + (' (%s)' % users[x]['user'] if isinstance(users.get(x), dict) and users[x].get('user') else '') for x in v['clients']]} for k, v in rows]}


def main(argv):
    settings = load_settings()
    command = argv[1] if len(argv) > 1 else 'status'
    if command == 'run':
        if not settings['enabled'] and not os.path.exists(os.path.join(STATE_DIR, 'sandbox.json')):
            return 0
        with open(os.path.join(STATE_DIR, 'sandbox.lock'), 'w') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return 0
            end = time.time() + 50
            state = process(settings)
            # somebody sits in front of a page and waits: do not let another minute go by
            while settings['enabled'] and settings['wait'] and not state.get('error') and time.time() < end:
                time.sleep(8)
                if any(x['state'] not in FINISHED for x in state['files'].values()) or any(x.endswith('.file') for x in os.listdir(folder())):
                    state = process(settings)
        return 0
    if command == 'test':
        error = problem(settings)
        try:
            if not error:
                Cape(settings, 15).known('0' * 64)
        except (OSError, ValueError) as exc:
            error = str(exc)
        print(json.dumps({'status': 'failed' if error else 'ok', 'message': error}))
        return 0
    print(json.dumps(status(settings)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
