"""
Shared files and programs in Microsoft 365, with a stand-in for Microsoft Graph
"""
import json
import re
import urllib.error
import urllib.parse

import pytest

from test_identity import cli  # noqa: F401
from lib import m365
from lib.events import EventStore
import m365 as script  # noqa: F811

if not hasattr(script, 'events'):
    import importlib.util
    import os
    spec = importlib.util.spec_from_file_location('m365_script', os.path.join(os.path.dirname(cli.__file__), 'm365.py'))
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)

CONFIG = {'tenant': 'tenant-1', 'client': 'c', 'secret': 'geheim', 'm365': True, 'personal': True, 'ready': True}
ANYONE = {'id': '1', 'roles': ['read'], 'link': {'scope': 'anonymous', 'type': 'edit', 'webUrl': 'https://x'}, 'expirationDateTime': '2027-01-31T00:00:00Z'}
COLLEAGUES = {'id': '2', 'roles': ['write'], 'link': {'scope': 'organization', 'type': 'edit'}}
OWNER = {'id': '3', 'roles': ['owner'], 'grantedToV2': {'siteUser': {'loginName': 'i:0#.f|membership|max@example.com', 'displayName': 'Max'}}}
GUEST = {'id': '4', 'roles': ['read'], 'expirationDateTime': '0001-01-01T00:00:00Z',
         'grantedToIdentitiesV2': [{'siteUser': {'loginName': 'i:0#.f|membership|bob_other.com#ext#@example.onmicrosoft.com', 'email': 'bob@other.com', 'displayName': 'Bob'}}]}


class Microsoft:
    def __init__(self):
        self.items = {'d1': {'a': ('offer.docx', [ANYONE, OWNER]), 'b': ('plan.xlsx', [COLLEAGUES, OWNER]), 'c': ('Project', [GUEST])}, 'd2': {'p': ('private.txt', [ANYONE])}}
        self.changed, self.asked, self.fail, self.token = {}, [], {}, 0
        self.grants = [{'clientId': 's1', 'consentType': 'Principal', 'principalId': 'u1', 'scope': 'Mail.Read User.Read offline_access'}, {'clientId': 's2', 'consentType': 'AllPrincipals', 'scope': 'User.Read'}]

    def __call__(self, request, timeout=0):
        url = urllib.parse.unquote(request.full_url)
        if 'oauth2/v2.0/token' in url:
            assert b'client_secret=geheim' in request.data
            return {'access_token': 't'}
        assert request.headers['Authorization'] == 'Bearer t' and request.get_method() == 'GET'
        path = url[len(m365.GRAPH) + 1:]
        self.asked.append(path)
        for text, code in self.fail.items():
            if text in path:
                raise m365.Problem('denied', code)
        if path.startswith('sites/getAllSites'):
            return {'value': [{'id': 's,1', 'displayName': 'Sales'}, {'id': 's,2', 'displayName': 'x', 'isPersonalSite': True}]}
        if re.match(r'sites/s,\d/drives', path):
            n = path[8]
            return {'value': [{'id': 'd' + n, 'name': 'Documents', 'owner': {'user': {'displayName': 'Erika'}}}]}
        match = re.match(r'drives/(\w+)/items/(\w+)/permissions', path)
        if match:
            item = self.items[match[1]].get(match[2])
            if item is None:
                raise m365.Problem('gone', 404)
            return {'value': item[1]}
        match = re.match(r'drives/(\w+)/root/delta', path)
        if match:
            assert request.headers['Prefer'] == 'hierarchicalsharing'
            drive = match[1]
            if 'token=' in path:
                found = self.changed.pop(drive, [])
            else:
                found = list(self.items[drive])
                if 'page2' not in path and len(found) > 1:
                    return {'value': [self.item(drive, found[0])], '@odata.nextLink': '%s/drives/%s/root/delta?page2' % (m365.GRAPH, drive)}
                found = found[1:] if 'page2' in path else found
            return {'value': [self.item(drive, x) for x in found] + [{'id': 'plain', 'name': 'internal.txt'}], '@odata.deltaLink': '%s/drives/%s/root/delta?token=1' % (m365.GRAPH, drive)}
        if path.startswith('servicePrincipals?'):
            return {'value': [{'id': 'g', 'appId': '00000003-0000-0000-c000-000000000000', 'displayName': 'Microsoft Graph', 'appOwnerOrganizationId': m365.MICROSOFT[0], 'appRoles': [{'id': 'r1', 'value': 'Files.Read.All'}, {'id': 'r2', 'value': 'User.Read.All'}]},
                              {'id': 's1', 'displayName': 'Nice Calendar', 'appOwnerOrganizationId': 'other', 'verifiedPublisher': {'displayName': None}},
                              {'id': 's2', 'displayName': 'Harmless', 'appOwnerOrganizationId': 'other'}, {'id': 's3', 'displayName': 'Backup', 'appOwnerOrganizationId': 'tenant-1'}]}
        if path.startswith('oauth2PermissionGrants'):
            return {'value': self.grants}
        if path.startswith('servicePrincipals/g/appRoleAssignedTo'):
            return {'value': [{'principalId': 's3', 'principalType': 'ServicePrincipal', 'appRoleId': 'r1'}, {'principalId': 's2', 'principalType': 'ServicePrincipal', 'appRoleId': 'r2'}]}
        raise AssertionError(path)

    def item(self, drive, name):
        item = self.items[drive].get(name)
        return {'id': name, 'deleted': {}} if item is None else {'id': name, 'name': item[0], 'webUrl': 'https://s/' + name, 'shared': {'scope': 'users'}, 'lastModifiedBy': {'user': {'displayName': 'Erika'}}}


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(script, 'FOLDER', str(tmp_path / 'm365'))
    monkeypatch.setattr(script, 'EVENTS_DB', str(tmp_path / 'events.db'))
    microsoft = Microsoft()

    def run(now, limit=1000, **config):
        return script.run(dict(CONFIG, **config), m365.Graph(CONFIG, microsoft, limit), now)
    return microsoft, run, tmp_path


def names(state):
    return {x['name']: [(y['kind'], y['who'], y['write'], y['until']) for y in x['links']] for x in state['files'].values()}


def events(tmp_path):
    store = EventStore(str(tmp_path / 'events.db'))
    try:
        return [x['detail'] for x in store.search(hours=10 ** 6, now=2e9)[1]]
    finally:
        store.close()


def test_files(world):
    microsoft, run, tmp_path = world
    state = run(1.8e9)
    assert names(state) == {'offer.docx': [('anyone', '', True, '2027-01-31T00:00:00Z')], 'private.txt': [('anyone', '', True, '2027-01-31T00:00:00Z')], 'Project': [('guest', 'bob@other.com', False, '')]}
    assert {x['place'] for x in state['files'].values()} == {'Sales', 'Erika'} and state['complete'] and not state['error'] and not state['notes']
    # what was there when we began is no news
    assert events(tmp_path) == [] and oct((tmp_path / 'm365' / 'state.json').stat().st_mode)[-3:] == '600'
    # later only the changes: one new, one gone, one is not shared any more
    microsoft.items['d1']['n'] = ('salaries.xlsx', [ANYONE])
    microsoft.items['d1'].pop('a')
    microsoft.items['d1']['c'] = ('Project', [OWNER])
    microsoft.changed = {'d1': ['n', 'a', 'c']}
    microsoft.asked.clear()
    state = run(1.8e9 + 3600)
    assert set(names(state)) == {'salaries.xlsx', 'private.txt'} and not any('page2' in x or 'getAllSites' in x for x in microsoft.asked)
    assert events(tmp_path) == ['Microsoft 365: salaries.xlsx can now be opened by everybody with the link']
    # only the permission was changed, and nobody tells us: noticed the next day
    microsoft.items['d1']['n'] = ('salaries.xlsx', [OWNER])
    assert 'salaries.xlsx' in names(run(1.8e9 + 7200)) and 'salaries.xlsx' not in names(run(1.8e9 + 100000))
    # the other way round: with the weekly run
    microsoft.items['d1']['b'] = ('plan.xlsx', [ANYONE])
    assert 'plan.xlsx' not in names(run(1.8e9 + 2 * 86400)) and 'plan.xlsx' in names(run(1.8e9 + 9 * 86400))


def test_programs(world):
    microsoft, run, tmp_path = world
    state = run(1.8e9)
    assert [(x['name'], x['own'], x['publisher'], x['scopes'], x['roles'], x['users'], x['all']) for x in state['apps']] == [
        ('Nice Calendar', False, '', ['Mail.Read'], [], 1, False), ('Backup', True, '', [], ['Files.Read.All'], 0, True)]
    microsoft.grants.append({'clientId': 's2', 'consentType': 'Principal', 'principalId': 'u2', 'scope': 'Files.ReadWrite.All'})
    run(1.8e9 + 90000)
    assert events(tmp_path) == ['Microsoft 365: the program "Harmless" may now use Files.ReadWrite.All']


def test_a_little_at_a_time(world):
    microsoft, run, _ = world
    state, runs = {}, 0
    while not state.get('complete') or state.get('busy'):
        state, runs = run(1.8e9 + runs * 3600, limit=6), runs + 1
        assert runs < 12
    assert runs > 2 and set(names(state)) == {'offer.docx', 'private.txt', 'Project'}


def test_not_permitted(world):
    microsoft, run, _ = world
    microsoft.fail = {'servicePrincipals': 403}
    state = run(1.8e9)
    assert 'Application.Read.All' in state['notes'][0] and len(state['files']) == 3
    microsoft.fail = {'sites/': 0}
    state = run(1.8e9 + 90000)
    # Microsoft does not answer: what is known stays
    assert state['error'] == 'denied' and state['files']


def test_accept_and_off(world, capsys):
    microsoft, run, tmp_path = world
    state = run(1.8e9)
    key = next(k for k, v in state['files'].items() if v['name'] == 'offer.docx')
    script.main(['', 'accept', key])
    rows = {x['name']: x['accepted'] for x in script.status(CONFIG)['files']}
    assert rows == {'offer.docx': True, 'private.txt': False, 'Project': False} and script.status(CONFIG)['files'][-1]['name'] == 'offer.docx'
    script.main(['', 'accept', key])
    assert not any(x['accepted'] for x in script.status(CONFIG)['files'])
    run(1.8e9 + 10, m365=False)
    assert not (tmp_path / 'm365' / 'state.json').exists()


def test_token_stays_with_microsoft():
    with pytest.raises(m365.EntraError):
        m365.Graph(CONFIG, Microsoft()).get('https://evil.example/v1.0/x')


def test_busy_servers(monkeypatch):
    pauses, answers = [], [429, 503, None]

    def urlopen(request, timeout):
        code = answers.pop(0)
        if code:
            raise urllib.error.HTTPError('u', code, 'x', {'Retry-After': '7'} if code == 429 else {}, None)
        import io
        return io.BytesIO(b'{"value": []}')
    monkeypatch.setattr(m365.urllib.request, 'urlopen', urlopen)
    assert m365.fetch('x', sleep=pauses.append) == {'value': []} and pauses == [7, 2]
    json.dumps(pauses)
