"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Microsoft 365 from the inside: which files in SharePoint, Teams and OneDrive can be
    opened by everybody with a link or by people from outside, and which programs may
    read mail and files. The web proxy can not see that, the files are already there.

    Only with permissions to read (Microsoft Graph, type application):
      Files.Read.All, Sites.Read.All             shared files
      Application.Read.All, DelegatedPermissionGrant.Read.All   programs, optional
    Nothing is changed and no content is read, only names and who may open them.

    The first run goes through all files, later ones only ask what is new. A change of
    the permissions alone is not always announced to an application that may only read:
    what was found is looked at again every day, and everything once a week.
"""
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .identity_entra import GRAPH, Entra, EntraError

# one run does not do more, the next one goes on where it stopped
REQUESTS = 3000
WEEK, DAY = 7 * 86400, 82800
MAX_FINDINGS = 20000
# permissions of programs that open other people's data
RISKY = re.compile(r'^(Mail\.(Read|ReadWrite|Send)|MailboxSettings\.ReadWrite|Files\.(Read|ReadWrite)(\.All)?|Sites\.(Read|ReadWrite|Manage|FullControl)\.All|Notes\.(Read|ReadWrite)\.All|'
                   r'Directory\.ReadWrite\.All|RoleManagement\.ReadWrite\.Directory|Application\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Chat\.(Read|ReadWrite)(\.All)?|'
                   r'ChannelMessage\.Read\.All|Contacts\.(Read|ReadWrite)|Calendars\.(Read|ReadWrite)|User\.ReadWrite\.All|EWS\.AccessAsUser\.All|full_access_as_app|full_access_as_user)$')
MICROSOFT = ('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')


class Budget(Exception):
    """ enough for this run """


class Problem(EntraError):
    def __init__(self, text, code=0):
        super().__init__(text)
        self.code = code


def fetch(request, timeout=60, sleep=time.sleep):
    for attempt in range(6):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 503, 504) and attempt < 5:
                try:
                    pause = int(exc.headers.get('Retry-After') or 0)
                except ValueError:
                    pause = 0
                sleep(min(300, max(pause, 2 ** attempt)))
                continue
            try:
                error = json.loads(exc.read()).get('error')
                text = error.get('message') if isinstance(error, dict) else str(error)
            except (ValueError, AttributeError):
                text = exc.reason
            raise Problem(str(text or exc.reason).splitlines()[0][:300], exc.code)
        except (OSError, ValueError) as exc:
            raise Problem('Microsoft can not be reached: %s' % exc)
    raise Problem('Microsoft answers with "too many requests"', 429)


class Graph(Entra):
    def __init__(self, config, fetcher=fetch, limit=REQUESTS):
        super().__init__(config, fetcher)
        self.left, self.prefer = limit, None

    def get(self, url):
        if not url.startswith(GRAPH + '/'):
            raise EntraError('unexpected address in an answer of Microsoft Graph')
        if self.left <= 0:
            raise Budget()
        self.left -= 1
        self.logon()
        headers = {'Authorization': 'Bearer ' + self.token}
        if self.prefer:
            headers['Prefer'] = self.prefer
        return self.fetch(urllib.request.Request(url, headers=headers))


def outside(permission):
    """ :return: (kind, who) when somebody from outside may open it, None otherwise """
    link = permission.get('link') or {}
    if link.get('scope') == 'anonymous':
        return 'anyone', ''
    people = [permission.get('grantedToV2') or {}] + list(permission.get('grantedToIdentitiesV2') or [])
    guests = []
    for person in people:
        user, site = person.get('user') or {}, person.get('siteUser') or {}
        login = (site.get('loginName') or '').lower()
        if '#ext#' in login or 'urn:spo:guest' in login or '#ext#' in (user.get('userPrincipalName') or '').lower():
            guests.append(user.get('email') or site.get('email') or user.get('displayName') or site.get('displayName') or '?')
    return ('guest', ', '.join(sorted(set(guests)))[:300]) if guests else None


def no_end(text):
    """ "0001-01-01T00:00:00Z" means never """
    return '' if not text or text.startswith('0001') else text


class Scan:
    def __init__(self, graph, state, personal=True, now=None):
        self.graph, self.state, self.personal, self.now = graph, state, personal, now or time.time()
        for key, value in (('drives', {}), ('files', {}), ('apps', []), ('notes', []), ('new', [])):
            state.setdefault(key, value)

    def note(self, text):
        if text not in self.state['notes']:
            self.state['notes'].append(text)

    # ------------------------------------------------------------ files
    def places(self):
        """ document libraries of all sites and the OneDrive of all users """
        drives = {}
        for site in self.graph.all('sites/getAllSites', select='id,displayName,webUrl,isPersonalSite', top=200):
            if site.get('isPersonalSite') and not self.personal:
                continue
            try:
                for drive in self.graph.all('sites/%s/drives' % urllib.parse.quote(site['id'], safe=','), select='id,name,webUrl,owner'):
                    owner = ((drive.get('owner') or {}).get('user') or {}).get('displayName') or ''
                    drives[drive['id']] = {'place': owner if site.get('isPersonalSite') and owner else site.get('displayName') or drive.get('name') or '', 'personal': bool(site.get('isPersonalSite'))}
            except Problem as exc:
                if exc.code not in (403, 404, 423):
                    raise
        return drives

    def look(self, drive, item):
        """ who may open this file or folder """
        key = '%s/%s' % (drive, item)
        try:
            permissions = list(self.graph.all('drives/%s/items/%s/permissions' % (urllib.parse.quote(drive), urllib.parse.quote(item))))
        except Problem as exc:
            if exc.code in (403, 404, 410):
                self.state['files'].pop(key, None)
                return
            raise
        found = []
        for permission in permissions:
            reason = outside(permission)
            if reason:
                kind, who = reason
                link = permission.get('link') or {}
                found.append({'kind': kind, 'who': who, 'write': 'write' in (permission.get('roles') or []) or 'owner' in (permission.get('roles') or []) or link.get('type') == 'edit',
                              'until': no_end(permission.get('expirationDateTime'))})
        if not found:
            self.state['files'].pop(key, None)
            return
        old = self.state['files'].get(key) or {}
        if not old and len(self.state['files']) >= MAX_FINDINGS:
            return self.note('more than %d shared files, not all are listed' % MAX_FINDINGS)
        about = self.pending.get(key) or old
        entry = {'name': about.get('name', ''), 'url': about.get('url', ''), 'folder': about.get('folder', False), 'place': (self.state['drives'].get(drive) or {}).get('place', ''),
                 'by': about.get('by', ''), 'links': found[:20], 'first': old.get('first') or self.now, 'seen': self.now}
        if not old and self.state.get('complete'):
            # shared since the last time, not one of the many that were there when we began
            self.state['new'].append(key)
        self.state['files'][key] = entry

    def files(self):
        self.pending, state = {}, self.state
        if self.now - state.get('listed', 0) > DAY:
            known = self.places()
            state['drives'] = {k: dict(state['drives'].get(k) or {}, **v) for k, v in known.items()}
            state['files'] = {k: v for k, v in state['files'].items() if k.split('/')[0] in known}
            state['listed'] = self.now
        for drive, about in sorted(state['drives'].items(), key=lambda x: x[1].get('asked', 0)):
            if self.now - about.get('asked', 0) < 3000 and not about.get('next'):
                continue
            if self.now - about.get('full', 0) > WEEK and not about.get('next'):
                about['next'], about['fresh'] = None, True
            url = about.get('next') or (None if about.get('fresh') else about.get('delta')) or \
                '%s/drives/%s/root/delta?$select=id,name,webUrl,folder,shared,deleted,lastModifiedBy' % (GRAPH, urllib.parse.quote(drive))
            while url:
                # only where something is shared, not every file below it
                self.graph.prefer = 'hierarchicalsharing'
                try:
                    page = self.graph.get(url)
                except Problem as exc:
                    if exc.code == 410:
                        # too long ago, from the beginning
                        about.update(next=None, delta=None, fresh=True)
                        break
                    if exc.code in (403, 404, 423):
                        about.update(asked=self.now, next=None)
                        break
                    raise
                finally:
                    self.graph.prefer = None
                for item in page.get('value') or []:
                    key = '%s/%s' % (drive, item.get('id'))
                    if item.get('deleted'):
                        state['files'].pop(key, None)
                    elif item.get('shared') is not None or key in state['files']:
                        self.pending[key] = {'name': item.get('name') or '', 'url': item.get('webUrl') or '', 'folder': 'folder' in item,
                                             'by': ((item.get('lastModifiedBy') or {}).get('user') or {}).get('displayName') or ''}
                        self.look(drive, item['id'])
                about['next'] = url = page.get('@odata.nextLink')
                if not url:
                    about.update(delta=page.get('@odata.deltaLink'), asked=self.now)
                    if about.pop('fresh', None) or not about.get('full'):
                        about['full'] = self.now
        if all(x.get('full') or x.get('asked') for x in state['drives'].values()):
            state['complete'] = True
        for key, entry in list(state['files'].items()):
            if self.now - entry['seen'] > DAY:
                self.look(*key.split('/', 1))

    # ------------------------------------------------------------ programs
    def apps(self):
        if self.now - self.state.get('apps_time', 0) < DAY:
            return
        people, names = {}, {}
        for item in self.graph.all('servicePrincipals', select='id,appId,displayName,appOwnerOrganizationId,verifiedPublisher,accountEnabled,appRoles', top=999):
            people[item['id']] = item
            if item.get('appId') in ('00000003-0000-0000-c000-000000000000', '00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000'):
                names[item['id']] = {x['id']: x.get('value') or '' for x in item.get('appRoles') or []}
        found = {}
        for grant in self.graph.all('oauth2PermissionGrants', top=999):
            risky = [x for x in (grant.get('scope') or '').split() if RISKY.match(x)]
            if risky:
                item = found.setdefault(grant['clientId'], {'scopes': set(), 'roles': set(), 'users': set(), 'all': False})
                item['scopes'].update(risky)
                if grant.get('consentType') == 'AllPrincipals':
                    item['all'] = True
                elif grant.get('principalId'):
                    item['users'].add(grant['principalId'])
        for resource, roles in names.items():
            for role in self.graph.all('servicePrincipals/%s/appRoleAssignedTo' % resource, top=999):
                name = roles.get(role.get('appRoleId'), '')
                if role.get('principalType') == 'ServicePrincipal' and RISKY.match(name):
                    found.setdefault(role['principalId'], {'scopes': set(), 'roles': set(), 'users': set(), 'all': False})['roles'].add(name)
        rows, before = [], {x['id'] for x in self.state['apps']}
        for key, item in found.items():
            app = people.get(key) or {}
            if app.get('appOwnerOrganizationId') in MICROSOFT or app.get('accountEnabled') is False:
                continue
            rows.append({'id': key, 'name': app.get('displayName') or key, 'publisher': (app.get('verifiedPublisher') or {}).get('displayName') or '',
                         'own': (app.get('appOwnerOrganizationId') or '').lower() == self.graph.config['tenant'].lower(), 'scopes': sorted(item['scopes']), 'roles': sorted(item['roles']),
                         'users': len(item['users']), 'all': item['all'] or bool(item['roles'])})
            if self.state.get('apps_time') and key not in before:
                self.state['new'].append('app/' + key)
        self.state['apps'] = sorted(rows, key=lambda x: (x['own'], bool(x['publisher']), x['name'].lower()))
        self.state['apps_time'] = self.now

    PARTS = (('apps', 'Application.Read.All and DelegatedPermissionGrant.Read.All'), ('files', 'Files.Read.All and Sites.Read.All'))

    def run(self):
        self.state.update(notes=[], new=[], error='', time=self.now, busy=False)
        for part, permission in self.PARTS:
            try:
                getattr(self, part)()
            except Budget:
                # goes on with the next run
                self.state['busy'] = True
            except Problem as exc:
                if exc.code in (401, 403):
                    self.note('not permitted, give the application %s: %s' % (permission, exc))
                else:
                    self.state['error'] = str(exc)
            except EntraError as exc:
                self.state['error'] = str(exc)
        return self.state
