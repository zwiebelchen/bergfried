"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Google Workspace from the inside: which files in Google Drive can be opened by
    everybody with a link or by people from outside, and which programs got access to
    mail and files. The sister of m365.py, with the same results for the same page.

    A service account with domain-wide delegation, only with permissions to read:
      admin.directory.user.readonly    the users of the domain
      drive.metadata.readonly          names of files and who may open them, no content
      admin.reports.audit.readonly     programs that users gave access to, optional
    It asks as each user for the files of this user: Google has no other way.

    The first run goes through all files, later ones ask for changes. Google names
    changes of the permissions, too. Links are looked for once a week everywhere.
"""
import base64
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

from . import m365
from .identity_entra import EntraError
from .m365 import Budget, DAY, MAX_FINDINGS, Problem, REQUESTS, WEEK

TOKEN = 'https://oauth2.googleapis.com/token'
SCOPE = 'https://www.googleapis.com/auth/'
USERS, FILES, AUDIT = SCOPE + 'admin.directory.user.readonly', SCOPE + 'drive.metadata.readonly', SCOPE + 'admin.reports.audit.readonly'
DIRECTORY, DRIVE, REPORTS = 'https://admin.googleapis.com/admin/directory/v1/', 'https://www.googleapis.com/drive/v3/', 'https://admin.googleapis.com/admin/reports/v1/'
# as long as Google keeps the log
AUDIT_DAYS = 175
RISKY = re.compile(r'^(https://mail\.google\.com/|https://www\.googleapis\.com/auth/(gmail\.(readonly|modify|compose|send|insert|settings\.(basic|sharing))|drive(\.readonly)?|documents(\.readonly)?|'
                   r'spreadsheets(\.readonly)?|presentations(\.readonly)?|calendar(\.readonly)?|contacts(\.readonly)?|chat\.messages(\.readonly)?|admin\.directory\.[a-z.]+|cloud-platform))$')
FIELDS = 'id,name,webViewLink,mimeType,driveId,ownedByMe,shared,trashed,owners(displayName),lastModifyingUser(displayName),permissions(type,role,emailAddress,domain,displayName,expirationTime,deleted)'
LINKS = "(visibility = 'anyoneWithLink' or visibility = 'anyoneCanFind') and trashed = false"
FOLDER = 'application/vnd.google-apps.folder'


def fetch(request, timeout=60):
    try:
        return m365.fetch(request, timeout)
    except Problem as exc:
        raise Problem(str(exc).replace('Microsoft', 'Google'), exc.code)


def key_of(text):
    """ :return: the key of the service account, empty when it is none """
    try:
        data = json.loads(text or '')
        if data.get('type') == 'service_account' and data['client_email'] and 'PRIVATE KEY' in data['private_key']:
            return data
    except (ValueError, KeyError, AttributeError, TypeError):
        pass
    return {}


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


def sign(key, data):
    """ RS256, with openssl of the system """
    with tempfile.NamedTemporaryFile(prefix='bergfried') as handle:
        # only root may read it, and it is gone right after
        handle.write(key.encode())
        handle.flush()
        result = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', handle.name], input=data, capture_output=True)
    if result.returncode or not result.stdout:
        raise EntraError('the key of the service account can not be used')
    return result.stdout


class Google:
    def __init__(self, config, fetcher=fetch, limit=REQUESTS, signer=sign):
        self.config, self.fetch, self.left, self.signer, self.tokens = config, fetcher, limit, signer, {}

    def token(self, user, scope):
        value, until = self.tokens.get((user, scope), ('', 0))
        if until > time.time():
            return value
        now, key = int(time.time()), self.config['key']
        text = b'.'.join(encode(json.dumps(x).encode()) for x in (
            {'alg': 'RS256', 'typ': 'JWT'}, {'iss': key['client_email'], 'sub': user, 'scope': scope, 'aud': TOKEN, 'iat': now, 'exp': now + 3600}))
        # always to Google, whatever address the file with the key names
        body = urllib.parse.urlencode({'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer', 'assertion': (text + b'.' + encode(self.signer(key['private_key'], text))).decode()})
        try:
            answer = self.fetch(urllib.request.Request(TOKEN, body.encode()))
        except Problem as exc:
            if exc.code == 400:
                # "unauthorized_client", "invalid_grant": not delegated or no such user
                raise Problem(str(exc), 401)
            raise
        self.tokens[(user, scope)] = answer['access_token'], time.time() + 3000
        return answer['access_token']

    def get(self, user, scope, url, **query):
        if self.left <= 0:
            raise Budget()
        self.left -= 1
        address = url + '?' + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        return self.fetch(urllib.request.Request(address, headers={'Authorization': 'Bearer ' + self.token(user, scope)}))


class Scan(m365.Scan):
    """ state['drives'] are the users here """

    @property
    def admin(self):
        return self.graph.config['admin']

    def users(self):
        found, domains, page = {}, set(), None
        while True:
            answer = self.graph.get(self.admin, USERS, DIRECTORY + 'users', customer='my_customer', maxResults=500, pageToken=page,
                                    fields='nextPageToken,users(id,primaryEmail,name/fullName,suspended,archived,aliases,nonEditableAliases)')
            for user in answer.get('users') or []:
                mail = user['primaryEmail'].lower()
                domains.update(x.rsplit('@', 1)[-1].lower() for x in [mail] + list(user.get('aliases') or []) + list(user.get('nonEditableAliases') or []))
                if not user.get('suspended') and not user.get('archived'):
                    found[user['id']] = {'mail': mail, 'place': (user.get('name') or {}).get('fullName') or mail}
            page = answer.get('nextPageToken')
            if not page:
                return found, domains

    def outside(self, permission):
        if permission.get('deleted'):
            return None
        if permission.get('type') == 'anyone':
            return 'anyone', ''
        domain = (permission.get('domain') or (permission.get('emailAddress') or '').rsplit('@', 1)[-1]).lower()
        if domain and domain not in self.state['domains'] and not domain.endswith('.gserviceaccount.com'):
            return 'guest', permission.get('emailAddress') or domain
        return None

    def keep(self, user, item):
        """ what is known now about one file, with the permissions in it """
        key, found = 'g/' + item['id'], {}
        old = self.state['files'].get(key)
        if item.get('trashed') or not (item.get('ownedByMe') or item.get('driveId')):
            # files of others come from their owner
            if item.get('trashed'):
                self.state['files'].pop(key, None)
            return
        if not item.get('ownedByMe') and 'permissions' not in item:
            # in a shared drive only those with more rights may see the list, others know the link alone
            if not item.get('link'):
                if item['id'] in self.looked:
                    # every member of the drive hears of the change
                    return
                self.looked.add(item['id'])
                try:
                    item['permissions'] = self.graph.get(user['mail'], FILES, DRIVE + 'files/%s/permissions' % urllib.parse.quote(item['id']), supportsAllDrives='true', pageSize=100,
                                                         fields='permissions(type,role,emailAddress,domain,displayName,expirationTime,deleted)').get('permissions')
                except Problem as exc:
                    if exc.code not in (403, 404):
                        raise
                    return
            else:
                item['permissions'] = [{'type': 'anyone', 'role': 'reader'}]
        for permission in item.get('permissions') or []:
            reason = self.outside(permission)
            if reason:
                kind, who = reason
                found[reason] = {'kind': kind, 'who': who, 'write': permission.get('role') in ('writer', 'fileOrganizer', 'organizer', 'owner'), 'until': permission.get('expirationTime') or ''}
        if not found:
            self.state['files'].pop(key, None)
            return
        if not old and len(self.state['files']) >= MAX_FINDINGS:
            return self.note('more than %d shared files, not all are listed' % MAX_FINDINGS)
        if not old and self.state.get('complete'):
            self.state['new'].append(key)
        self.state['files'][key] = {
            'name': item.get('name') or '', 'url': item.get('webViewLink') or '', 'folder': item.get('mimeType') == FOLDER, 'place': user['place'] if item.get('ownedByMe') else 'Shared drive',
            'by': (item.get('lastModifyingUser') or {}).get('displayName') or '', 'links': sorted(found.values(), key=lambda x: x['kind'])[:20], 'first': (old or {}).get('first') or self.now,
            'seen': self.now, 'user': user['id']}

    def pages(self, about, name, **query):
        """ files.list, page by page; where it stopped is remembered """
        while True:
            answer = self.graph.get(about['mail'], FILES, DRIVE + 'files', pageToken=about.get('next'), fields='nextPageToken,files(%s)' % FIELDS, pageSize=100, **query)
            for item in answer.get('files') or []:
                yield item
            about['next'] = answer.get('nextPageToken')
            if not about['next']:
                about['step'] = name
                return

    def everything(self, about):
        """ all files of one user, then links in the shared drives """
        if not about.get('step'):
            if not about.get('next'):
                # first this, so that nothing is lost in between
                about['fresh'] = self.graph.get(about['mail'], FILES, DRIVE + 'changes/startPageToken', supportsAllDrives='true')['startPageToken']
                about['began'] = self.now
            for item in self.pages(about, 'own', corpora='user', q="'me' in owners and trashed = false"):
                if item.get('shared') or 'g/' + item['id'] in self.state['files']:
                    self.keep(about, item)
        if about['step'] == 'own':
            for item in self.pages(about, 'links', corpora='allDrives', includeItemsFromAllDrives='true', supportsAllDrives='true', q=LINKS):
                if item.get('driveId'):
                    self.keep(about, dict(item, link=True, ownedByMe=False))
        # of this user and not seen in the whole run: not shared any more, or deleted
        self.state['files'] = {k: v for k, v in self.state['files'].items() if v['user'] != about['id'] or v['seen'] >= about['began']}
        about.update(step=None, delta=about.pop('fresh'), full=self.now, asked=self.now)

    def changes(self, about):
        while True:
            answer = self.graph.get(about['mail'], FILES, DRIVE + 'changes', pageToken=about['delta'], pageSize=100, includeItemsFromAllDrives='true', supportsAllDrives='true',
                                    fields='nextPageToken,newStartPageToken,changes(fileId,removed,file(%s))' % FIELDS)
            for change in answer.get('changes') or []:
                item, key = change.get('file'), 'g/%s' % change.get('fileId')
                if change.get('removed') or not item:
                    # out of sight for this user, for the owner it may still be there
                    if (self.state['files'].get(key) or {}).get('user') == about['id']:
                        self.state['files'].pop(key)
                else:
                    self.keep(about, item)
            about['delta'] = answer.get('nextPageToken') or answer.get('newStartPageToken') or about['delta']
            if not answer.get('nextPageToken'):
                about['asked'] = self.now
                return

    def files(self):
        state, self.looked = self.state, set()
        if self.now - state.get('listed', 0) > DAY:
            known, domains = self.users()
            state['drives'] = {k: dict(state['drives'].get(k) or {}, id=k, **v) for k, v in known.items()}
            state['domains'] = sorted(domains)
            state['files'] = {k: v for k, v in state['files'].items() if v['user'] in known}
            state['listed'] = self.now
        for about in sorted(state['drives'].values(), key=lambda x: x.get('asked', 0)):
            running = about.get('next') or about.get('step')
            if self.now - about.get('asked', 0) < 3000 and not running:
                continue
            try:
                if running or not about.get('delta') or self.now - about.get('full', 0) > WEEK:
                    self.everything(about)
                else:
                    self.changes(about)
            except Problem as exc:
                if exc.code == 401 and not any(x.get('full') for x in state['drives'].values()):
                    # nobody is allowed: the delegation is missing
                    raise
                if exc.code in (400, 401, 403, 404, 410):
                    # a mark that is too old, or a user without Google Drive: from the beginning the next time
                    about.update(asked=self.now, next=None, step=None, delta=None)
                    continue
                raise
        if all(x.get('full') or x.get('asked') for x in state['drives'].values()):
            state['complete'] = True

    def apps(self):
        """ out of the log of Google: who gave which program access to what """
        if self.now - self.state.get('apps_time', 0) < DAY:
            return
        began = self.state.get('apps_time')
        since = max(self.now - AUDIT_DAYS * 86400, (began or 0) - 7200)
        grants, page, before = self.state.setdefault('grants', {}), None, {x['id'] for x in self.state['apps']}
        entries = []
        while True:
            answer = self.graph.get(self.admin, AUDIT, REPORTS + 'activity/users/all/applications/token', maxResults=1000, pageToken=page,
                                    startTime=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(since)))
            entries.extend(answer.get('items') or [])
            page = answer.get('nextPageToken')
            if not page:
                break
        # the newest comes first
        for entry in reversed(entries):
            user = (entry.get('actor') or {}).get('email') or (entry.get('actor') or {}).get('profileId') or '?'
            for event in entry.get('events') or []:
                about = {x.get('name'): x.get('multiValue') or x.get('value') or '' for x in event.get('parameters') or []}
                client = about.get('client_id')
                if not isinstance(client, str) or not client:
                    continue
                if event.get('name') == 'revoke':
                    (grants.get(client) or {}).get('users', {}).pop(user, None)
                elif event.get('name') == 'authorize':
                    scope = about.get('scope') or []
                    risky = sorted(x for x in (scope.split() if isinstance(scope, str) else scope) if RISKY.match(x))
                    if risky:
                        item = grants.setdefault(client, {'name': '', 'users': {}})
                        item['name'] = about.get('app_name') or item['name']
                        item['users'][user] = sorted(set(item['users'].get(user) or []) | set(risky))
        rows = []
        for client, item in list(grants.items()):
            if not item['users']:
                del grants[client]
                continue
            scopes = sorted({x.replace(SCOPE, '').replace('https://mail.google.com/', 'gmail') for y in item['users'].values() for x in y})
            rows.append({'id': client, 'name': item['name'] or client, 'publisher': '', 'own': False, 'scopes': scopes, 'roles': [], 'users': len(item['users']), 'all': False})
            if began and client not in before:
                self.state['new'].append('app/' + client)
        self.state['apps'] = sorted(rows, key=lambda x: (-x['users'], x['name'].lower()))
        self.state['apps_time'] = self.now

    PARTS = (('apps', 'admin.reports.audit.readonly'), ('files', 'admin.directory.user.readonly and drive.metadata.readonly'))
