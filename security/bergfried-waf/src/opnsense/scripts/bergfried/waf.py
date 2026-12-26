#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Web application firewall (os-bergfried-waf): settings, certificates and
    state of bergfried-wafd.

        waf.py apply    write the settings, restart the service when they changed
        waf.py renew    the same, only when it runs already (cron, new certificates)
        waf.py signout  end all sign-ins
        waf.py status   state, counters and hits for the settings page

    The settings come straight from config.xml: the private keys must not pass
    through a template that others can read. New settings are tried first, a
    service that runs keeps its old ones when they do not load.
"""
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET

CONFIG = os.environ.get('BERGFRIED_WAF_CONFIG', '/conf/config.xml')
STATE_DIR = os.environ.get('BERGFRIED_WAF_STATE', '/var/db/bergfried-waf')
DAEMON = os.environ.get('BERGFRIED_WAFD', '/usr/local/sbin/bergfried-wafd')
RC = os.environ.get('BERGFRIED_WAF_RC', '/usr/local/etc/rc.d/bergfried_wafd')
PIDFILE = os.environ.get('BERGFRIED_WAF_PID', '/var/run/bergfried_wafd.pid')
CONFIGCTL = os.environ.get('BERGFRIED_CONFIGCTL', '/usr/local/sbin/configctl')
HTTPS_PORT, HTTP_PORT = 18443, 18080        # only on the loopback interface, pf redirects to them
# bergfried_loopback6() of os-bergfried: packets from the network can not be redirected to ::1
LOOPBACK6 = 'fd62:6572:6766::1'
WEEK = 7 * 86400
LOGIN = 'https://login.microsoftonline.com/%s/v2.0'
CALLBACK = '/.bergfried/callback'

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def run(args, **kwargs):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=150, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(args, 1, '', str(exc))


def path(name):
    return os.path.join(STATE_DIR, name)


def load_json(name):
    try:
        with open(path(name)) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(name, text):
    """ readable for root only, never half written """
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    handle, tmp = tempfile.mkstemp(dir=STATE_DIR)
    with os.fdopen(handle, 'w') as output:
        output.write(text)
        output.flush()
        os.fsync(output.fileno())
    os.replace(tmp, path(name))


def csv(text):
    return [x.strip() for x in (text or '').split(',') if x.strip()]


def pem(text):
    try:
        return base64.b64decode(text or '').decode().strip()
    except ValueError:
        return ''


def names_of(certificate):
    """ (host names, end of validity) """
    out = run(['openssl', 'x509', '-noout', '-ext', 'subjectAltName', '-enddate'], input=certificate + '\n').stdout
    end = re.search(r'notAfter=(.+)', out)
    try:
        expires = time.mktime(time.strptime(end.group(1).strip(), '%b %d %H:%M:%S %Y GMT')) - time.timezone
    except (AttributeError, ValueError):
        expires = None
    return [x.lower() for x in re.findall(r'DNS:([^,\s]+)', out)], expires


def covers(names, host):
    if host in names or host == '*':
        return True
    return not host.startswith('*.') and '*.' + host.partition('.')[2] in names


def group_ids(names, config, ask, entra=None):
    """
    Microsoft names groups by their object ID in the token, Microsoft is only asked when settings are applied
    :return: (IDs, [problems]), a name that can not be translated is left out and lets nobody in
    """
    from lib import identity_entra
    known, result, problems = load_json('groups.json'), [], []
    for name in names:
        plain = identity_entra.plain_name(name)[0]
        if not ask:
            if known.get(plain.lower()):
                result.append(known[plain.lower()])
            else:
                problems.append('group "%s" not found in Entra ID' % plain)
            continue
        try:
            entra = entra or identity_entra.Entra(config)
            known[plain.lower()] = entra.group_id(plain)
        except identity_entra.GroupMissing:
            known.pop(plain.lower(), None)
            problems.append('group "%s" not found in Entra ID' % plain)
        except identity_entra.EntraError as exc:
            problems.append('group "%s": %s' % (plain, exc))
        if known.get(plain.lower()):
            result.append(known[plain.lower()])
    if names and ask:
        write('groups.json', json.dumps(known))
    return result, problems


def session_key():
    """ for the cookies of the signed in users, survives restarts """
    try:
        with open(path('session.key')) as handle:
            return handle.read()
    except (OSError, ValueError):
        write('session.key', base64.b64encode(os.urandom(32)).decode())
        return session_key()


class Settings:
    """ what config.xml says """

    def __init__(self, ask=False):
        self.ask = ask
        root = ET.parse(CONFIG).getroot()
        node = root.find('./OPNsense/BergfriedWaf')
        get = (lambda x: '') if node is None else (lambda x: node.findtext(x) or '')
        self.enabled = get('enabled') == '1'
        self.interfaces, self.internal = csv(get('interfaces')), csv(get('internal'))
        self.fail_open = get('fail_open') == '1'
        self.problems = []
        self.provider = None
        self.redirects = []
        entra = None
        self.certificates = {}
        authorities = {x.findtext('refid'): x for x in root.findall('./ca')}
        available = {x.findtext('refid'): x for x in root.findall('./cert')}
        self.sites = []
        if node is not None:
            entra = self.sign_in(get, root)
        for item in [] if node is None else node.findall('./sites/site'):
            if item.findtext('enabled') != '1':
                continue
            name, hosts, names = item.findtext('name') or '', csv(item.findtext('hosts')), []
            for refid in csv(item.findtext('certificates')):
                self.use(refid, name, available, authorities, names)
            missing = [x for x in hosts if not covers(names, x)]
            if missing:
                self.problems.append('%s: no certificate for %s' % (name, ', '.join(missing)))
            backend = (item.findtext('backend') or '').rstrip('/')
            self.sites.append({
                'id': item.get('uuid') or name, 'name': name, 'hosts': hosts, 'backend': backend,
                # renewals of certificates over HTTP (ACME) go to the same machine
                'http_backend': 'http://' + self.host_of(backend), 'verify': item.findtext('verify') == '1',
                'block': item.findtext('mode') == 'block', 'paranoia': int(item.findtext('paranoia') or 1),
                'answers': item.findtext('answers') if item.findtext('answers') in ('report', 'block') else '',
                'inspect_bytes': int(item.findtext('inspect_kb') or 1024) * 1024,
                # Coraza loads its rules once per site, the order must not matter for "changed"
                'exceptions': sorted(set(csv(item.findtext('exceptions')))),
                'login': self.login(item, name, entra) if item.findtext('login') == '1' else None,
                'device': self.device(item, name, authorities, root) if item.findtext('device') == '1' else None})
            if self.sites[-1]['login']:
                self.redirects += ['https://%s%s' % (x, CALLBACK) for x in hosts]
        page = get('logon_host').lower()
        if page and self.provider:
            names = []
            for refid in csv(get('logon_certificate')):
                self.use(refid, 'logon page', available, authorities, names)
            if not covers(names, page):
                self.problems.append('logon page: no certificate for %s' % page)
            self.redirects.append('https://%s%s' % (page, CALLBACK))
            self.provider['page'] = page
        self.active = self.enabled and bool(self.interfaces) and bool(self.sites or (self.provider or {}).get('page')) and bool(self.certificates)
        if self.enabled and not self.active:
            self.problems.append('no interface is chosen' if not self.interfaces else 'no site is switched on' if not self.sites
                                 else 'no usable certificate')

    def sign_in(self, get, root):
        """ the provider for the sign-in, Entra ID with the application of the page Users """
        if get('provider') == 'custom':
            issuer, client, secret, config = get('oidc_issuer').rstrip('/'), get('oidc_client'), get('oidc_secret'), None
        else:
            node = root.find('./OPNsense/BergfriedIdentity')
            values = {k: '' if node is None else (node.findtext('entra_' + k) or '').strip() for k in ('tenant', 'client', 'secret')}
            issuer, client, secret, config = LOGIN % values['tenant'] if values['tenant'] else '', values['client'], values['secret'], values
        if issuer and client and secret:
            self.provider = {'issuer': issuer, 'client': client, 'secret': secret, 'key': session_key(), 'page': ''}
        elif get('logon_host'):
            self.problems.append('logon page: the provider is not set up')
        return config

    def login(self, item, name, entra):
        if self.provider is None:
            self.problems.append('%s: sign-in is on, but the provider is not set up' % name)
        allowed = csv(item.findtext('allow'))
        users = [x[5:].strip().lower() for x in allowed if x.startswith('user:')]
        groups = [x[6:].strip() for x in allowed if x.startswith('group:')]
        if entra is not None and groups and self.provider:
            groups, problems = group_ids(groups, entra, self.ask)
            self.problems += ['%s: %s' % (name, x) for x in problems]
            if not groups and not users:
                # an empty list would let everybody in
                groups = ['nobody']
        return {'users': sorted(users), 'groups': sorted(groups), 'exempt': csv(item.findtext('login_exempt')), 'open': csv(item.findtext('login_open')),
                'hours': int(item.findtext('login_hours') or 8)}

    def device(self, item, name, authorities, root):
        """ the authority whose certificates the own devices have; without one nobody gets in """
        chosen = [x for x in csv(item.findtext('device_ca')) if x in authorities and pem(authorities[x].findtext('crt'))]
        if not chosen:
            self.problems.append('%s: choose the authority of the own devices, until then nobody can open the site' % name)
        lists = [pem(x.findtext('text')) for x in root.findall('./crl') if x.findtext('caref') in chosen]
        if any('Version 2' not in run(['openssl', 'crl', '-noout', '-text'], input=x + '\n').stdout for x in lists if x):
            self.problems.append('%s: the revocation list of the devices can not be read (version 2 is needed), until then nobody can open the site' % name)
        return {'ca': ''.join(pem(authorities[x].findtext('crt')) + '\n' for x in chosen), 'crl': [x + '\n' for x in lists if x],
                'exempt': csv(item.findtext('login_exempt')), 'open': csv(item.findtext('login_open'))}

    def use(self, refid, name, available, authorities, names):
        """ adds a certificate, names gets the host names in it """
        found = available.get(refid)
        if found is None or not pem(found.findtext('prv')):
            self.problems.append('%s: a certificate is missing or has no private key' % name)
            return
        if refid not in self.certificates:
            self.certificates[refid] = self.certificate(found, authorities)
        entry = self.certificates[refid]
        names += entry['names']
        if entry['expires'] and entry['expires'] < time.time() + 14 * 86400:
            self.problems.append('the certificate %s %s' % (entry['name'], time.strftime(
                'expires on %Y-%m-%d', time.localtime(entry['expires'])) if entry['expires'] > time.time() else 'has expired'))

    @staticmethod
    def host_of(backend):
        host = urllib.parse.urlsplit(backend).hostname or ''
        return '[%s]' % host if ':' in host else host

    @staticmethod
    def certificate(node, authorities):
        chain, own = [], pem(node.findtext('crt'))
        parent, seen = node.findtext('caref'), set()
        while parent in authorities and parent not in seen:
            seen.add(parent)
            chain.append(authorities[parent])
            parent = authorities[parent].findtext('caref')
        # clients know the root themselves
        chain = [pem(x.findtext('crt')) for x in chain if x.findtext('caref') or len(chain) == 1]
        names, expires = names_of(own)
        return {'name': node.findtext('descr') or node.findtext('refid'), 'cert': '\n'.join([own] + [x for x in chain if x and x not in own]) + '\n',
                'key': pem(node.findtext('prv')) + '\n', 'names': names, 'expires': expires}

    def daemon(self):
        return {'https': ['127.0.0.1:%d' % HTTPS_PORT, '[::1]:%d' % HTTPS_PORT] + loopback6(HTTPS_PORT), 'http': ['127.0.0.1:%d' % HTTP_PORT, '[::1]:%d' % HTTP_PORT] + loopback6(HTTP_PORT),
                'user': 'nobody', 'events': path('events.jsonl'), 'stats': path('stats.json'), 'logons': path('logons.jsonl'),
                'provider': self.provider,
                'certificates': [{k: x[k] for k in ('name', 'cert', 'key')} for x in self.certificates.values()], 'sites': self.sites}

    def rules(self):
        return {'active': self.active, 'interfaces': self.interfaces, 'internal': self.internal, 'fail_open': self.fail_open,
                'https_port': HTTPS_PORT, 'http_port': HTTP_PORT}


def loopback6(port):
    """ [address and port] when it is there, the service would not start otherwise """
    run(['/sbin/ifconfig', 'lo0', 'inet6', LOOPBACK6, 'prefixlen', '128', 'alias'])
    return ['[%s]:%d' % (LOOPBACK6, port)] if LOOPBACK6 + ' ' in str(run(['/sbin/ifconfig', 'lo0', 'inet6']).stdout or '') else []


def running():
    return run(['/bin/pgrep', '-F', PIDFILE]).returncode == 0


def answers(timeout=1.0):
    try:
        socket.create_connection(('127.0.0.1', HTTPS_PORT), timeout).close()
        return True
    except OSError:
        return False


def redirect(rules):
    """ the redirection in pf, the filter is only loaded again when it changes """
    text = json.dumps(rules, sort_keys=True)
    try:
        with open(path('rules.json')) as handle:
            if handle.read() == text:
                return
    except (OSError, ValueError):
        if not rules['active']:
            return
    write('rules.json', text)
    run([CONFIGCTL, 'filter', 'reload'])


def apply():
    settings = Settings(ask=True)
    rules = settings.rules()
    if not settings.active:
        # first the redirection, so that nobody meets a closed door
        redirect(dict(rules, active=False))
        run([RC, 'onestop'])
        # no keys are left behind
        for name in ('wafd.json', 'bypass'):
            if os.path.exists(path(name)):
                os.remove(path(name))
        return 'ERROR ' + '; '.join(settings.problems) if settings.enabled else 'OK switched off'
    text = json.dumps(settings.daemon(), sort_keys=True)
    try:
        with open(path('wafd.json')) as handle:
            changed = handle.read() != text
    except OSError:
        changed = True
    # an updated service with the same settings has to start again, too
    with open(DAEMON, 'rb') as handle:
        version = hashlib.sha256(handle.read()).hexdigest()
    changed = changed or load_json('applied.json').get('version') != version
    if changed:
        write('new.json', text)
        result = run([DAEMON, '-c', path('new.json'), '-check'])
        if result.returncode != 0:
            os.remove(path('new.json'))
            return 'ERROR not applied, the settings do not load: %s' % (result.stderr.strip().split('\n')[-1][:500] or 'no answer')
        os.replace(path('new.json'), path('wafd.json'))
        write('applied.json', json.dumps({'version': version}))
        run([RC, 'onestop'])
    if changed or not running():
        run([RC, 'onestart'])
        for _ in range(120):
            if answers():
                break
            time.sleep(0.5)
        else:
            return 'ERROR bergfried-wafd does not answer, see the log'
    redirect(rules)
    return 'OK %d sites%s' % (len(settings.sites), ''.join(', ' + x for x in settings.problems))


def common_path(paths):
    """ where an exception has to apply, None: everywhere """
    if len(paths) == 1:
        found = next(iter(paths))
        return found if found != '/' and re.fullmatch(r'/[A-Za-z0-9._~/%@:+-]*', found) else None
    prefix = os.path.commonprefix(sorted(paths))
    prefix = prefix[:prefix.rfind('/') + 1]
    return prefix if len(prefix) > 1 and re.fullmatch(r'/[A-Za-z0-9._~/%@:+-]*', prefix) else None


def hits(sites, now=None):
    """ the events of the last seven days by site and rule """
    now = now or time.time()
    ids = {x['name']: x for x in sites}
    result = {}
    try:
        with open(path('events.jsonl'), errors='replace') as handle:
            lines = handle.readlines()
    except OSError:
        return []
    for line in lines:
        try:
            item = json.loads(line)
            if now - item['time'] > WEEK:
                continue
            for rule in item['rules'] or []:
                if not rule['id']:
                    # a sign-in
                    continue
                key = (item['site'], rule['id'])
                entry = result.setdefault(key, {'text': rule['text'], 'count': 0, 'paths': {}, 'sources': {}, 'last': 0})
                entry['count'] += 1
                entry['last'] = max(entry['last'], item['time'])
                entry['paths'][item['path']] = entry['paths'].get(item['path'], 0) + 1
                entry['sources'][item['src']] = entry['sources'].get(item['src'], 0) + 1
        except (ValueError, KeyError, TypeError):
            continue

    def most(values):
        return sorted(values, key=lambda x: -values[x])[:4]
    rows = []
    for (site, rule), x in result.items():
        where = common_path(set(x['paths']))
        entry = '%06d%s' % (rule, ' ' + where if where else '')
        known = ids.get(site)
        done = known and any(y == '%06d' % rule or (where and y.startswith('%06d ' % rule) and where.startswith(y[7:])) for y in known['exceptions'])
        rows.append({'site': site, 'uuid': known['id'] if known and not done else None, 'rule': rule, 'entry': entry, 'text': x['text'],
                     'count': x['count'], 'last': x['last'], 'paths': most(x['paths']), 'sources': most(x['sources'])})
    return sorted(rows, key=lambda x: -x['count'])[:200]


def sign_ins():
    """ the last ones, newest first """
    rows = []
    try:
        with open(path('events.jsonl'), errors='replace') as handle:
            for line in handle:
                if '"id":0,' in line:
                    try:
                        item = json.loads(line)
                        rows.append({'time': item['time'], 'site': item['site'], 'user': item.get('user', ''), 'src': item['src'],
                                     'ok': item['action'] == 'pass', 'text': item['rules'][0]['text']})
                    except (ValueError, KeyError, IndexError, TypeError):
                        continue
    except OSError:
        pass
    return rows[:-51:-1]


def status():
    settings = Settings()
    stats = load_json('stats.json')
    active = bool(load_json('rules.json').get('active')) and answers()
    problems = list(settings.problems)
    if settings.active and not active:
        problems.append('the service does not run, press Apply')
    if active and os.path.exists(path('bypass')):
        problems.append('requests pass unchecked at the moment')
    sites = []
    for site in settings.sites:
        target = urllib.parse.urlsplit(site['backend'])
        if active:
            try:
                socket.create_connection((target.hostname, target.port or (443 if target.scheme == 'https' else 80)), 2).close()
            except (OSError, ValueError) as exc:
                problems.append('%s: the web server %s does not answer (%s)' % (site['name'], site['backend'], exc))
        counts = (stats.get('sites') or {}).get(site['id']) or {}
        sites.append(dict({k: counts.get(k, 0) for k in ('requests', 'attacks', 'blocked')}, name=site['name'], block=site['block'], login=bool(site['login'])))
    return {'enabled': settings.enabled, 'active': active, 'problems': problems, 'sites': sites, 'hits': hits(settings.sites),
            'redirects': settings.redirects, 'signins': sign_ins()}


def main(argv):
    command = argv[1] if len(argv) > 1 else ''
    if command == 'apply':
        print(apply())
    elif command == 'renew':
        print(apply() if load_json('rules.json').get('active') else 'OK switched off')
    elif command == 'signout':
        if os.path.exists(path('session.key')):
            os.remove(path('session.key'))
        print(apply() if load_json('rules.json').get('active') else 'OK switched off')
    elif command == 'status':
        print(json.dumps(status()))
    else:
        print('usage: waf.py apply|renew|signout|status', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
