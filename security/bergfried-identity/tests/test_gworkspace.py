"""
Shared files and programs in Google Workspace, with a stand-in for the servers of Google
"""
import base64
import json
import re
import subprocess
import urllib.parse

import pytest

from test_m365 import script  # noqa: F401
from lib import gworkspace
from lib.events import EventStore

ANYONE = {'type': 'anyone', 'role': 'writer'}
OWNER = {'type': 'user', 'role': 'owner', 'emailAddress': 'erika@example.com'}
COLLEAGUE = {'type': 'user', 'role': 'writer', 'emailAddress': 'max@Example.org'}
COMPANY = {'type': 'domain', 'role': 'reader', 'domain': 'example.com'}
GUEST = {'type': 'user', 'role': 'reader', 'emailAddress': 'bob@other.com', 'expirationTime': '2027-01-31T00:00:00Z'}
MAIL, DRIVE = 'https://www.googleapis.com/auth/gmail.readonly', 'https://www.googleapis.com/auth/drive'


class Google:
    """ files[user][id] = (name, permissions); team = files of a shared drive """

    def __init__(self):
        self.files = {'erika@example.com': {'a1': ('offer', [OWNER, ANYONE]), 'b1': ('plan', [OWNER, COLLEAGUE, COMPANY]), 'c1': ('project', [OWNER, GUEST]), 'e1': ('mine', [OWNER])},
                      'max@example.org': {'m1': ('secret', [OWNER, ANYONE])}, 'new@example.com': {}}
        self.team = {'t1': ('team', [ANYONE])}
        self.changed, self.asked, self.denied, self.log, self.size = {}, [], [], [self.grant('authorize', 'erika@example.com', 'c1.apps', 'Nice Calendar', [MAIL, 'openid'])], 2

    @staticmethod
    def grant(name, user, client, app, scopes):
        return {'actor': {'email': user}, 'events': [{'name': name, 'parameters': [{'name': 'client_id', 'value': client}, {'name': 'app_name', 'value': app}, {'name': 'scope', 'multiValue': scopes}]}]}

    def item(self, user, key):
        if key in self.team:
            return {'id': key, 'name': self.team[key][0], 'driveId': 'd', 'webViewLink': 'https://drive.google.com/' + key}
        name, permissions = self.files[user][key]
        return {'id': key, 'name': name, 'ownedByMe': True, 'shared': len(permissions) > 1, 'permissions': permissions, 'webViewLink': 'https://drive.google.com/' + key, 'lastModifyingUser': {'displayName': 'Erika'}}

    def __call__(self, request, timeout=0):
        if request.full_url == gworkspace.TOKEN:
            claim = json.loads(base64.urlsafe_b64decode(urllib.parse.parse_qs(request.data.decode())['assertion'][0].split('.')[1] + '=='))
            assert claim['aud'] == gworkspace.TOKEN and claim['scope'].endswith('.readonly') and 0 < claim['exp'] - claim['iat'] <= 3600
            if claim['sub'] in self.denied or claim['scope'].rsplit('/', 1)[-1] in self.denied:
                raise gworkspace.Problem('unauthorized_client', 400)
            return {'access_token': claim['sub']}
        user = request.headers['Authorization'][7:]
        assert request.get_method() == 'GET'
        url = urllib.parse.urlsplit(request.full_url)
        query, path = dict(urllib.parse.parse_qsl(url.query)), url.path
        self.asked.append((user, path.rsplit('/', 1)[-1]))
        if path.endswith('/directory/v1/users'):
            assert user == 'admin@example.com'
            return {'users': [{'id': 'u%d' % i, 'primaryEmail': x, 'name': {'fullName': x.split('@')[0].title()}} for i, x in enumerate(self.files)] + [{'id': 'x', 'primaryEmail': 'gone@example.com', 'suspended': True}]}
        if path.endswith('/applications/token'):
            return {'items': self.log}
        if path.endswith('/startPageToken'):
            return {'startPageToken': '1'}
        if path.endswith('/changes'):
            return {'newStartPageToken': '2', 'changes': [{'fileId': x, 'removed': True} if x not in self.files[user] and x not in self.team else {'fileId': x, 'file': self.item(user, x)} for x in self.changed.pop(user, [])]}
        if path.endswith('/permissions'):
            return {'permissions': self.team[re.search(r'files/(\w+)/', path)[1]][1]}
        assert path.endswith('/drive/v3/files')
        if query['corpora'] == 'allDrives':
            return {'files': [self.item(user, x) for x in self.team if ANYONE in self.team[x][1]]}
        keys, start = list(self.files[user]), int(query.get('pageToken') or 0)
        more = {'nextPageToken': str(start + self.size)} if start + self.size < len(keys) else {}
        return dict(more, files=[self.item(user, x) for x in keys[start:start + self.size]])


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(script, 'FOLDER', str(tmp_path / 'm365'))
    monkeypatch.setattr(script, 'EVENTS_DB', str(tmp_path / 'events.db'))
    google = Google()
    config = {'m365': True, 'personal': True, 'ready': True, 'admin': 'admin@example.com', 'key': {'client_email': 's@p.iam.gserviceaccount.com', 'private_key': 'x'}}

    def run(now, limit=1000, **more):
        return script.run(dict(config, **more), gworkspace.Google(config, google, limit, lambda key, data: b'sig'), now, 'google')
    return google, run, tmp_path


def names(state):
    return {x['name']: [(y['kind'], y['who'], y['write'], y['until']) for y in x['links']] for x in state['files'].values()}


def events(tmp_path):
    store = EventStore(str(tmp_path / 'events.db'))
    try:
        return [x['detail'] for x in store.search(hours=10 ** 6, now=2e9)[1]]
    finally:
        store.close()


def test_files(world):
    google, run, tmp_path = world
    state = run(1.8e9)
    # colleagues in another domain of the same company are not from outside
    assert names(state) == {'offer': [('anyone', '', True, '')], 'project': [('guest', 'bob@other.com', False, '2027-01-31T00:00:00Z')], 'secret': [('anyone', '', True, '')], 'team': [('anyone', '', False, '')]}
    assert state['complete'] and not state['error'] and not state['notes'] and events(tmp_path) == []
    assert {x['name']: x['place'] for x in state['files'].values()} == {'offer': 'Erika', 'project': 'Erika', 'secret': 'Max', 'team': 'Shared drive'}
    # later only the changes: a permission taken back, a new one, one deleted, one in the shared drive for two members
    google.files['erika@example.com'].update(a1=('offer', [OWNER]), n1=('salaries', [OWNER, ANYONE]))
    del google.files['max@example.org']['m1']
    google.team['t2'] = ('minutes', [GUEST])
    google.changed = {'erika@example.com': ['a1', 'n1', 't2'], 'max@example.org': ['m1', 't2']}
    google.asked.clear()
    state = run(1.8e9 + 3600)
    assert set(names(state)) == {'project', 'team', 'salaries', 'minutes'} and not any(x[1] in ('files', 'users') for x in google.asked)
    assert [x[1] for x in google.asked].count('permissions') == 1
    assert sorted(events(tmp_path)) == ['Google Workspace: minutes can now be opened by bob@other.com', 'Google Workspace: salaries can now be opened by everybody with the link']
    # with the weekly run what nobody told us
    google.files['erika@example.com']['c1'] = ('project', [OWNER])
    assert 'project' in names(run(1.8e9 + 86400)) and 'project' not in names(run(1.8e9 + 9 * 86400))


def test_a_little_at_a_time(world):
    google, run, _ = world
    google.size, state, runs = 1, {}, 0
    while not state.get('complete') or state.get('busy'):
        state, runs = run(1.8e9 + runs * 3600, limit=4), runs + 1
        assert runs < 20
    assert runs > 2 and set(names(state)) == {'offer', 'project', 'secret', 'team'}


def test_programs(world):
    google, run, tmp_path = world
    state = run(1.8e9)
    assert [(x['name'], x['scopes'], x['users']) for x in state['apps']] == [('Nice Calendar', ['gmail.readonly'], 1)]
    # the newest comes first in the log
    google.log = [google.grant('revoke', 'erika@example.com', 'c1.apps', 'Nice Calendar', [MAIL]), google.grant('authorize', 'max@example.org', 'c2.apps', 'Copy it', [DRIVE]),
                  google.grant('authorize', 'max@example.org', 'c3.apps', 'Harmless', ['openid'])]
    state = run(1.8e9 + 90000)
    assert [x['name'] for x in state['apps']] == ['Copy it'] and events(tmp_path) == ['Google Workspace: the program "Copy it" may now use drive']


def test_not_permitted(world):
    google, run, _ = world
    google.denied = ['admin.reports.audit.readonly', 'new@example.com']
    state = run(1.8e9)
    # one user without Google Drive does not stop the others
    assert len(state['notes']) == 1 and 'admin.reports.audit.readonly' in state['notes'][0] and len(state['files']) == 4 and state['complete']


def test_no_delegation(world):
    google, run, _ = world
    google.denied = ['drive.metadata.readonly']
    state = run(1.8e9)
    assert any('drive.metadata.readonly' in x for x in state['notes']) and not state['files'] and not state.get('complete')


def test_off_does_not_touch_the_other(world):
    _, run, tmp_path = world
    script.write('state.json', {'files': {}})
    run(1.8e9)
    assert (tmp_path / 'google' / 'state.json').exists() and oct((tmp_path / 'google').stat().st_mode)[-3:] == '700'
    run(1.8e9 + 10, m365=False)
    assert not (tmp_path / 'google' / 'state.json').exists() and (tmp_path / 'm365' / 'state.json').exists()


def test_key(tmp_path):
    for text in ('', 'x', '[]', '{"type": "authorized_user"}', '{"type": "service_account", "client_email": "x", "private_key": null}'):
        assert gworkspace.key_of(text) == {}
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-out', str(tmp_path / 'key')], check=True, capture_output=True)
    subprocess.run(['openssl', 'pkey', '-in', str(tmp_path / 'key'), '-pubout', '-out', str(tmp_path / 'pub')], check=True)
    # line breaks of the file get lost in a password field, those in the key are written as \\n
    text = json.dumps({'type': 'service_account', 'client_email': 'x', 'token_uri': 'https://evil.example', 'private_key': (tmp_path / 'key').read_text()}, indent=2).replace('\n', '')
    (tmp_path / 'sig').write_bytes(gworkspace.sign(gworkspace.key_of(text)['private_key'], b'hello'))
    assert subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(tmp_path / 'pub'), '-signature', str(tmp_path / 'sig')], input=b'hello', capture_output=True).returncode == 0
    with pytest.raises(gworkspace.EntraError):
        gworkspace.sign('-----BEGIN PRIVATE KEY-----', b'x')
