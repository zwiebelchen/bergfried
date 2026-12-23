"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Central management: this firewall gives its policies to others, over their
    API. Every distribution is a version that can be compared and used again.

    The other side is Api/RemoteController.php and Distribution.php: it checks
    everything with the models of OPNsense before it uses anything, and goes
    back to its previous settings when we do not reach it any more afterwards.
"""
import base64
import concurrent.futures
import difflib
import hashlib
import http.client
import json
import os
import re
import ssl
import time
import urllib.parse
import xml.etree.ElementTree as ET

CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
# part: (node of the configuration, [what of it])
PARTS = {
    'rules': ('Bergfried', ['objects', 'security', 'policies']),
    'protection': ('Bergfried', ['enforce', 'threat', 'quarantine', 'behavior', 'logging']),
    'htmlfilter': ('BergfriedHtmlFilter', None),
    'dlp': ('BergfriedDlp', None),
    'quota': ('BergfriedQuota', None),
    'cloud': ('BergfriedCloud', None),
}
KEEP = 50
CONFIRM = 300
TIMEOUT = 60


class RemoteError(Exception):
    pass


def certificate(url, timeout=10):
    """ SHA-256 of the certificate that the firewall shows """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    where = urllib.parse.urlsplit(url)
    connection = http.client.HTTPSConnection(where.hostname, where.port or 443, timeout=timeout, context=context)
    try:
        connection.connect()
        return hashlib.sha256(connection.sock.getpeercert(True)).hexdigest()
    except (OSError, ssl.SSLError) as exc:
        raise RemoteError('not reachable: %s' % exc)
    finally:
        connection.close()


def names(text):
    return [x.strip() for x in (text or '').split(',') if x.strip()]


def for_groups(parts, groups):
    """ the parts without the policies that are only for other groups of firewalls """
    if 'rules' not in parts:
        return parts
    root = ET.fromstring(parts['rules']['xml'])
    for parent in root.findall('./security') + root.findall('./policies'):
        for item in list(parent):
            limit = item.find('firewalls')
            if limit is None:
                continue
            wanted = names(limit.text)
            if wanted and not set(wanted) & set(groups):
                parent.remove(item)
            else:
                # the other side has no groups, there the policy simply counts
                item.remove(limit)
    return dict(parts, rules=dict(parts['rules'], xml=ET.tostring(root, encoding='unicode')))


class Firewall:
    def __init__(self, item):
        self.uuid = item.get('uuid')
        self.name, self.url, self.key, self.secret, self.fingerprint = (
            (item.findtext(x) or '').strip() for x in ('name', 'url', 'key', 'secret', 'fingerprint'))
        self.groups = names(item.findtext('groups'))
        self.interfaces = dict(x.split('=', 1) for x in (item.findtext('interfaces') or '').split(',') if '=' in x)

    def ask(self, action, /, timeout=TIMEOUT, **fields):
        # the fields may have any name, also "command"
        where = urllib.parse.urlsplit(self.url)
        context = ssl.create_default_context()
        if self.fingerprint:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(where.hostname, where.port or 443, timeout=timeout, context=context)
        try:
            connection.connect()
            # the key is only sent to the right firewall
            if self.fingerprint and hashlib.sha256(connection.sock.getpeercert(True)).hexdigest() != self.fingerprint:
                raise RemoteError('shows another certificate than before')
            headers = {'Authorization': 'Basic ' + base64.b64encode(('%s:%s' % (self.key, self.secret)).encode()).decode(), 'Accept': 'application/json'}
            body = None
            if fields:
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
                body = urllib.parse.urlencode(fields)
            connection.request('POST' if fields else 'GET', '/api/bergfried/remote/' + action, body, headers)
            answer = connection.getresponse()
            text = answer.read(4 << 20)
        except ssl.SSLCertVerificationError as exc:
            raise RemoteError('the certificate is not trusted (%s): read it in the dialog of the firewall' % exc.verify_message)
        except (OSError, http.client.HTTPException) as exc:
            raise RemoteError('not reachable: %s' % exc)
        finally:
            connection.close()
        if answer.status in (401, 403):
            raise RemoteError('the API key is wrong or its user does not have the privilege for the central management')
        if answer.status == 404:
            raise RemoteError('Bergfried is missing there or too old')
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if answer.status != 200 or not isinstance(data, dict):
            raise RemoteError('unexpected answer (%d)' % answer.status)
        return data


class Central:
    def __init__(self, state_dir, config=None, now=None):
        root = ET.parse(config or CONFIG).getroot()
        self.root = root
        self.now = now or time.time()
        self.base = os.path.join(state_dir, 'central')
        node = root.find('./OPNsense/BergfriedCentral')
        self.parts = [x for x in ((node.findtext('parts') if node is not None else '') or 'rules').split(',') if x in PARTS]
        self.firewalls = [Firewall(x) for x in (node.findall('./firewalls/firewall') if node is not None else []) if x.findtext('enabled') == '1']
        self.lists = node is not None and node.findtext('lists') != '0'
        self.approval = node is not None and node.findtext('approval') == '1'
        self.hostname = '%s.%s' % (root.findtext('./system/hostname') or '', root.findtext('./system/domain') or '')

    # ---------------------------------------------------------------- versions
    def current(self):
        """ parts as they are set here now """
        result = {}
        for key in self.parts:
            name, children = PARTS[key]
            node = self.root.find('./OPNsense/' + name)
            if node is None:
                continue
            copy = ET.Element(name)
            for child in node:
                if children is None or child.tag in children:
                    copy.append(ET.fromstring(ET.tostring(child)))
            for item in copy.iter():
                # blanks between the elements only
                if len(item) and not (item.text or '').strip():
                    item.text = None
                item.tail = None
            result[key] = {'version': node.get('version') or '', 'xml': ET.tostring(copy, encoding='unicode')}
        return result

    def file(self, version):
        return os.path.join(self.base, 'versions', '%s.json' % version)

    def load(self, version):
        with open(self.file(version)) as handle:
            return json.load(handle)

    def versions(self):
        """ newest first, without the content """
        try:
            names = [x[:-5] for x in os.listdir(os.path.join(self.base, 'versions')) if re.match(r'^v\d+\.json$', x)]
        except OSError:
            return []
        result = []
        for name in sorted(names, key=lambda x: -int(x[1:])):
            try:
                data = self.load(name)
            except (OSError, ValueError):
                continue
            result.append({k: data.get(k) for k in ('id', 'time', 'user', 'comment', 'approved')})
        return result

    def store(self, user, comment, parts=None):
        """ a new version, or the last one when nothing has changed """
        parts = parts or self.current()
        known = self.versions()
        if known and self.load(known[0]['id'])['parts'] == parts:
            return self.load(known[0]['id'])
        data = {'id': 'v%d' % (int(known[0]['id'][1:]) + 1 if known else 1), 'time': self.now, 'user': user, 'comment': comment, 'parts': parts}
        self.write(data)
        for old in known[KEEP - 1:]:
            os.remove(self.file(old['id']))
        return data

    def write(self, data):
        os.makedirs(os.path.dirname(self.file('x')), mode=0o700, exist_ok=True)
        with os.fdopen(os.open(self.file(data['id']) + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as handle:
            json.dump(data, handle)
        os.replace(self.file(data['id']) + '.tmp', self.file(data['id']))

    def diff(self, version):
        """ from a version to the settings now, in lines a person can read """
        before, after = lines(self.load(version)['parts']), lines(self.current())
        return {'version': version, 'diff': [x for x in difflib.unified_diff(before, after, version, 'now', lineterm='', n=0) if not x.startswith('@@')][:2000]}

    def give_lists(self, state_dir):
        """ the managed firewalls do not have to download the lists themselves :return: {name: number or problem} """
        from .share import Shared, give
        if not self.lists or not self.firewalls:
            return {}

        def one(firewall):
            try:
                return firewall.name, give(Shared(state_dir), lambda command, data: firewall.ask('lists', timeout=300, command=command, data=json.dumps(data)))
            except (RemoteError, OSError) as exc:
                # away or older: it asks the sources itself
                return firewall.name, str(exc)
        return dict(self.every(one))

    # ------------------------------------------------------------ distribution
    def every(self, function, firewalls=None):
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            return list(pool.map(function, self.firewalls if firewalls is None else firewalls))

    def data(self, version, firewall):
        return json.dumps({'id': version['id'], 'manager': self.hostname, 'parts': for_groups(version['parts'], firewall.groups), 'interfaces': firewall.interfaces, 'confirm': CONFIRM})

    def check(self, version=None, firewalls=None):
        version = version or {'id': 'check', 'parts': self.current()}

        def one(firewall):
            try:
                answer = firewall.ask('check', data=self.data(version, firewall))
                problems = answer.get('problems') or []
                if answer.get('status') != 'ok':
                    problems = problems or ['refused']
            except RemoteError as exc:
                problems = [str(exc)]
            return {'uuid': firewall.uuid, 'name': firewall.name, 'ok': not problems, 'problems': problems}
        return self.every(one, firewalls)

    def progress(self, **data):
        os.makedirs(self.base, mode=0o700, exist_ok=True)
        tmp = os.path.join(self.base, 'push.json.tmp')
        with open(tmp, 'w') as handle:
            json.dump(dict(data, time=time.time()), handle)
        os.replace(tmp, os.path.join(self.base, 'push.json'))
        return data

    def last_push(self):
        try:
            with open(os.path.join(self.base, 'push.json')) as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return {}
        # interrupted by a restart
        return dict(data, running=data.get('running') and time.time() - data['time'] < CONFIRM + 300)

    def push(self, version, user='', groups='*', comment='', pause=5):
        """
        nothing changes anywhere unless every firewall that can be reached accepts it
        :param groups: only the firewalls in one of these groups, * for all of them
        """
        data = self.store(user, comment) if version == 'new' else self.load(version)
        firewalls = [x for x in self.firewalls if groups == '*' or set(names(groups)) & set(x.groups)]
        if not data.get('approved'):
            if self.approval and user in ('', data['user']):
                return self.progress(running=False, version=data['id'], done=False, waiting=True, groups=groups, results=[])
            data['approved'] = user
            self.write(data)
        self.progress(running=True, version=data['id'], results=[])
        checked = self.check(data, firewalls)
        refused = [x for x in checked if not x['ok'] and not any('reachable' in y for y in x['problems'])]
        if refused:
            return self.progress(running=False, version=data['id'], done=False, results=checked)
        reachable = set(x['uuid'] for x in checked if x['ok'])

        def one(firewall):
            result = {'uuid': firewall.uuid, 'name': firewall.name, 'ok': False}
            if firewall.uuid not in reachable:
                return dict(result, problems=[x for y in checked if y['uuid'] == firewall.uuid for x in y['problems']])
            try:
                answer = firewall.ask('import', data=self.data(data, firewall))
                if answer.get('status') != 'ok':
                    return dict(result, problems=answer.get('problems') or ['refused'])
            except RemoteError as exc:
                return dict(result, problems=[str(exc)])
            # it says yes when the new rules are in use: only a firewall that still answers then keeps them
            problem, end = '', time.time() + CONFIRM - 20
            while time.time() < end:
                time.sleep(pause)
                try:
                    if firewall.ask('confirm', timeout=10, id=data['id']).get('status') == 'ok':
                        return dict(result, ok=True, problems=[])
                    problem = 'it did not finish in time'
                except RemoteError as exc:
                    problem = str(exc)
            return dict(result, problems=['%s, it goes back to its previous settings within %d minutes' % (problem, CONFIRM // 60 + 1)])
        return self.progress(running=False, version=data['id'], done=True, groups=groups, results=self.every(one, firewalls))

    def status(self):
        versions = self.versions()
        newest = versions[0]['id'] if versions else ''

        def one(firewall):
            row = {'uuid': firewall.uuid, 'name': firewall.name, 'url': firewall.url, 'groups': firewall.groups, 'reachable': False}
            try:
                answer = firewall.ask('status', timeout=15)
            except RemoteError as exc:
                return dict(row, problem=str(exc))
            state = answer.get('distribution') or {}
            return dict(row, reachable=True, problem='', hostname=answer.get('hostname'), version=state.get('id') or '', changed=bool(state.get('changed')),
                        pending=bool(state.get('pending')), current=bool(newest) and state.get('id') == newest and not state.get('changed'),
                        failed=[str(x.get('name')) for x in (answer.get('checks') or {}).get('failed') or []], summary=answer.get('summary') or {})
        return {'firewalls': self.every(one), 'versions': versions, 'push': self.last_push(), 'approval': self.approval, 'groups': sorted({y for x in self.firewalls for y in x.groups}), 'waiting': not versions or self.load(newest)['parts'] != self.current()}


def lines(parts):
    """ one line per setting: policies / Employees / action = block """
    result = []

    def walk(node, path):
        name = node.findtext('name') or node.findtext('description') or node.get('uuid')
        path = path + [node.tag if node.get('uuid') is None else '"%s"' % name]
        if len(node):
            for child in node:
                walk(child, path)
        elif (node.text or '').strip():
            for line in node.text.strip().splitlines():
                result.append('%s = %s' % (' / '.join(path), line.strip()[:300]))
    for key in sorted(parts):
        for child in ET.fromstring(parts[key]['xml']):
            walk(child, [])
    return result
