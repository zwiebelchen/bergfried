"""
Tests for os-bergfried-identity: logon sessions, groups, policies with users.
Needs the Bergfried core from the same repository (security/bergfried).
"""
import json
import os
import shutil
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
IDENTITY = os.path.join(HERE, '..', 'src', 'opnsense')
BERGFRIED = os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense')
sys.path.insert(0, os.path.join(BERGFRIED, 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))

import lib  # noqa: E402
import lib.sources  # noqa: E402

PLUGIN_LIB = os.path.join(IDENTITY, 'scripts', 'bergfried', 'lib')
lib.__path__.append(PLUGIN_LIB)
from lib.identity_store import IdentityStore, normalize_address, normalize_user  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from test_compiler import render  # noqa: E402

sys.path.insert(0, os.path.join(IDENTITY, 'scripts', 'bergfried'))
import identity as cli  # noqa: E402

NOW = 1766390000.0


def spool(store, events, dc='dc03', received=NOW):
    os.makedirs(store.spool, exist_ok=True)
    name = os.path.join(store.spool, '%f.json' % time.time())
    with open(name, 'w') as handle:
        json.dump({'dc': dc, 'version': '1.0', 'received': received, 'events': events}, handle)


def event(user, ip, when=NOW, event_id=4768, domain='INTERN'):
    return {'id': event_id, 'time': when, 'user': user, 'domain': domain, 'ip': ip, 'workstation': 'pc'}


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv('BERGFRIED_IDENTITY_DIR', str(tmp_path / 'identity'))
    os.makedirs(str(tmp_path / 'identity'))
    return IdentityStore(str(tmp_path / 'identity'))


def test_normalize():
    assert normalize_user('INTERN\\JDoe') == 'jdoe'
    assert normalize_user('jdoe@intern.x-map.de') == 'jdoe'
    assert normalize_address('::ffff:192.168.40.23') == '192.168.40.23'
    assert normalize_address('::1') is None and normalize_address('-') is None
    assert normalize_address('fe80::1') is None
    assert normalize_address('2001:db8::5') == '2001:db8::5'


def test_sessions(store):
    spool(store, [
        event('jdoe', '192.168.40.23', NOW - 100),
        event('PC23$', '192.168.40.23', NOW - 50),          # computer account
        event('backup', '192.168.40.23', NOW - 40),         # ignored service account
        event('ANONYMOUS LOGON', '192.168.40.24', NOW - 40),
        event('mmuster', '::ffff:192.168.40.30', NOW - 30),
        event('old', '192.168.40.31', NOW - 9 * 3600),      # older than the timeout
        event('nobody', '127.0.0.1', NOW),
    ])
    used = store.process(480, ['Backup'], now=NOW)
    assert used == 2
    sessions = store.sessions()
    assert set(sessions) == {'192.168.40.23', '192.168.40.30'}
    assert sessions['192.168.40.23']['user'] == 'jdoe' and sessions['192.168.40.23']['dc'] == 'dc03'
    assert store.agents()['dc03']['events'] == 2
    assert not os.listdir(store.spool)

    # a later event refreshes, another user on the same address takes over
    spool(store, [event('jdoe', '192.168.40.23', NOW + 600)])
    store.process(480, [], now=NOW + 600)
    assert store.sessions()['192.168.40.23']['last'] == NOW + 600
    assert store.sessions()['192.168.40.23']['first'] == NOW - 100
    spool(store, [event('mmuster', '192.168.40.23', NOW + 700)])
    store.process(480, [], now=NOW + 700)
    assert store.sessions()['192.168.40.23']['user'] == 'mmuster'
    # an older event of another user does not replace a newer logon
    spool(store, [event('jdoe', '192.168.40.23', NOW + 650)])
    store.process(480, [], now=NOW + 710)
    assert store.sessions()['192.168.40.23']['user'] == 'mmuster'

    # expiry
    store.process(480, [], now=NOW + 700 + 480 * 60 + 1)
    assert store.sessions() == {}


def test_resolve_groups(store):
    spool(store, [event('jdoe', '192.168.40.23'), event('mmuster', '192.168.40.30'),
                  event('jdoe', '2001:db8::23')])
    store.process(480, [], now=NOW)
    with open(store.path('groups.json'), 'w') as handle:
        json.dump({'marketing': {'name': 'Marketing', 'members': ['jdoe'], 'synced': NOW},
                   'broken': {'name': 'Broken', 'members': ['mmuster'], 'error': 'bind failed'}}, handle)
    addresses, warnings = store.resolve(['group:Marketing'])
    assert addresses == ['192.168.40.23/32', '2001:db8::23/128'] and warnings == []
    addresses, warnings = store.resolve(['group:broken', 'user:INTERN\\JDoe', 'group:unknown'])
    assert addresses == ['192.168.40.23/32', '192.168.40.30/32', '2001:db8::23/128']
    assert any('bind failed' in x for x in warnings) and any('unknown' in x for x in warnings)


CONFIG = """
<opnsense>
<interfaces><lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan></interfaces>
<OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <objects>
    <object uuid="11111111-0000-0000-0000-000000000001">
      <enabled>1</enabled><name>Social</name><networks>198.51.100.0/24</networks><domains>social.example</domains>
    </object>
  </objects>
  <policies>
    <policy uuid="eeeeeeee-1111-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>custom:11111111-0000-0000-0000-000000000001</selectors><users>group:Marketing</users>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
"""


@pytest.fixture
def with_source():
    path = os.path.join(PLUGIN_LIB, 'sources')
    lib.sources.__path__.append(path)
    yield
    lib.sources.__path__.remove(path)
    sys.modules.pop('lib.sources.identity', None)


def test_policy_with_group(tmp_path, store, with_source):
    with open(store.path('groups.json'), 'w') as handle:
        json.dump({'marketing': {'name': 'Marketing', 'members': ['jdoe']}}, handle)
    state = tmp_path / 'state'

    # nobody logged on: the rules stay, they match nobody
    status = compile_policy(render(tmp_path, CONFIG), str(state))[0]
    item = status['policies']['eeeeeeee-1111-0000-0000-000000000001']
    assert item['users'] == 0 and any('none of these users' in x for x in item['warnings'])
    rules = json.loads((state / 'pf_rules.json').read_text())
    table = rules['source_tables'][0]['table']
    assert table.startswith('bergfried_u_') and len(table) == 28
    assert rules['rules'][0]['rule']['from'] == '<%s>' % table
    assert open(rules['source_tables'][0]['file']).read() == ''
    dns = json.loads((state / 'dns_policies.json').read_text())
    assert dns['policies'][0]['source_nets'] == ['0.0.0.0/32', '::/128']

    # jdoe logs on inside lan, mmuster is no member, 10.9.9.9 is outside the local network
    now = time.time()
    spool(store, [event('jdoe', '192.168.40.23', now), event('jdoe', '10.9.9.9', now),
                  event('mmuster', '192.168.40.30', now)], received=now)
    store.process(480, [], now=now)
    status = compile_policy(render(tmp_path, CONFIG), str(state))[0]
    assert status['policies']['eeeeeeee-1111-0000-0000-000000000001']['users'] == 1
    assert json.loads((state / 'pf_rules.json').read_text())['rules'] == rules['rules']
    assert open(rules['source_tables'][0]['file']).read() == '192.168.40.23/32\n'
    dns = json.loads((state / 'dns_policies.json').read_text())
    assert dns['policies'][0]['source_nets'] == ['192.168.40.23/32']
    assert status['dns_changed']


def test_without_identity_plugin(tmp_path):
    status = compile_policy(render(tmp_path, CONFIG), str(tmp_path / 'state'))[0]
    item = status['policies']['eeeeeeee-1111-0000-0000-000000000001']
    assert any('os-bergfried-identity' in x for x in item['warnings'])


def test_process_debounce(store, tmp_path):
    calls = []
    settings = {'enabled': True, 'timeout': 480, 'ignore': []}
    entries = [('group:Marketing',), ('user:mmuster',)]
    with open(store.path('groups.json'), 'w') as handle:
        json.dump({'marketing': {'name': 'Marketing', 'members': ['jdoe']}}, handle)

    def apply():
        calls.append(1)
        return 'OK'

    spool(store, [event('jdoe', '192.168.40.23', NOW)])
    assert cli.process(store, settings, entries, now=NOW, apply=apply)['applied']
    # irrelevant user: nothing to do
    spool(store, [event('someone', '192.168.40.40', NOW + 5)])
    result = cli.process(store, settings, entries, now=NOW + 5, apply=apply)
    assert not result['applied'] and not result['pending'] and len(calls) == 1
    # relevant, but too soon: held back, the cron run applies it
    spool(store, [event('mmuster', '192.168.40.30', NOW + 10)])
    assert cli.process(store, settings, entries, now=NOW + 10, apply=apply)['pending']
    assert cli.process(store, settings, entries, now=NOW + 60, apply=apply)['applied']
    assert len(calls) == 2
    # switched off: everybody is gone
    assert cli.process(store, dict(settings, enabled=False), entries, now=NOW + 120, apply=apply)['applied']
    assert store.sessions() == {}


def test_sessions_report(store):
    spool(store, [event('jdoe', '192.168.40.23', NOW)])
    store.process(480, [], now=NOW)
    with open(store.path('groups.json'), 'w') as handle:
        json.dump({'marketing': {'name': 'Marketing', 'members': ['jdoe'], 'synced': NOW}}, handle)
    report = cli.sessions_report(store, [('group:Marketing',)])
    assert report['sessions'][0]['address'] == '192.168.40.23'
    assert report['sessions'][0]['groups'] == ['Marketing']
    assert report['groups'][0] == {'name': 'Marketing', 'members': 1, 'synced': NOW, 'error': None, 'local': False}
    assert 'dc03' in report['agents']


def test_agent_script_shape():
    """ no PowerShell here: at least check structure and the events it reads """
    script = open(os.path.join(IDENTITY, 'data', 'bergfried', 'identity', 'bergfried-agent.ps1')).read()
    for needle in ('EventID=4768', 'EventID=4769', 'EventID=4624', '/api/bergfried/identity/ingest',
                   'DataProtectionScope]::LocalMachine', "EndsWith('$')", 'EventLogReader', 'Register-ScheduledTask'):
        assert needle in script, needle


# ---------------------------------------------------------------- local users (VPN, captive portal)

from lib import identity_local  # noqa: E402

OPENVPN = {'server': {'1': {'status': 'ok', 'client_list': [
    {'common_name': 'max', 'username': 'UNDEF', 'virtual_address': '10.8.0.6', 'virtual_ipv6_address': ''},
    {'common_name': 'laptop-cert', 'username': 'Erika', 'virtual_address': '10.8.0.10',
     'virtual_ipv6_address': 'fd00:8::1000'},
]}}}
IPSEC = {'pools': {}, 'leases': [{'pool': 'p', 'address': '10.9.0.1', 'online': True, 'user': 'jan'},
                                  {'pool': 'p', 'address': '10.9.0.2', 'online': False, 'user': 'old'}]}
PORTAL = [{'userName': 'gast1', 'ipAddress': '192.168.50.20', 'ipAddresses': ['192.168.50.20']}]
CONFIG_XML = """<opnsense><system>
<user><name>max</name><uid>2000</uid></user><user><name>Erika</name><uid>2001</uid></user>
<user><name>jan</name><uid>2002</uid></user>
<group><name>admins</name><member>0</member></group>
<group><name>VPN-Kinder</name><member>2000</member><member>2002</member></group>
<group><name>Buero</name><member>2001,2002</member></group>
</system></opnsense>"""


def fake_run(command):
    return {'ovpn_status.py': OPENVPN, 'list_leases.py': IPSEC, 'listClients.py': PORTAL}[os.path.basename(command[0])]


def test_local_collect():
    logons = identity_local.collect(run=fake_run)
    assert {(x['user'], x['address'], x['source']) for x in logons} == {
        ('max', '10.8.0.6', 'openvpn'), ('Erika', '10.8.0.10', 'openvpn'), ('Erika', 'fd00:8::1000', 'openvpn'),
        ('jan', '10.9.0.1', 'ipsec'), ('gast1', '192.168.50.20', 'captiveportal')}


def test_local_groups(tmp_path):
    path = tmp_path / 'config.xml'
    path.write_text(CONFIG_XML)
    groups = identity_local.groups(str(path))
    assert groups['vpn-kinder']['members'] == ['jan', 'max'] and groups['vpn-kinder']['name'] == 'VPN-Kinder'
    assert groups['buero']['members'] == ['erika', 'jan'] and groups['admins']['members'] == []
    assert identity_local.groups(str(tmp_path / 'missing.xml')) == {}


def test_local_sessions_follow_connection(store, tmp_path):
    path = tmp_path / 'config.xml'
    path.write_text(CONFIG_XML)
    store.save_local_groups(identity_local.groups(str(path)))
    store.sync_local(identity_local.collect(run=fake_run), now=NOW)
    nets, warnings = store.resolve(['group:VPN-Kinder', 'user:gast1'])
    assert nets == ['10.8.0.6/32', '10.9.0.1/32', '192.168.50.20/32'] and not warnings
    # an agent logon at a VPN address does not take it over, and agent sessions do not expire it
    spool(store, [event('someone', '10.8.0.6', NOW + 5)])
    store.process(480, [], now=NOW + 5 + 480 * 60 + 1)
    assert store.sessions()['10.8.0.6']['user'] == 'max'
    # disconnected: gone at once
    store.sync_local([x for x in identity_local.collect(run=fake_run) if x['user'] != 'max'], now=NOW + 60)
    assert '10.8.0.6' not in store.sessions()
    assert store.sessions()['10.9.0.1']['first'] == NOW


def test_local_and_directory_groups_merge(store):
    with open(store.path('groups.json'), 'w') as handle:
        json.dump({'buero': {'name': 'Buero', 'members': ['ad-user']}}, handle)
    store.save_local_groups({'buero': {'name': 'Buero', 'members': ['jan'], 'local': True}})
    assert store.groups()['buero']['members'] == ['ad-user', 'jan']


def test_process_with_local_users(store, tmp_path):
    path = tmp_path / 'config.xml'
    path.write_text(CONFIG_XML)

    class Local:
        @staticmethod
        def collect():
            return identity_local.collect(run=fake_run)

        @staticmethod
        def groups():
            return identity_local.groups(str(path))

    calls = []
    settings = {'enabled': True, 'timeout': 480, 'ignore': [], 'local': True}
    entries = [('group:VPN-Kinder',)]
    result = cli.process(store, settings, entries, now=NOW, apply=lambda: calls.append(1) or 'OK', local=Local)
    assert result['applied'] and store.resolve(['group:VPN-Kinder'])[0] == ['10.8.0.6/32', '10.9.0.1/32']
    report = cli.sessions_report(store, entries)
    assert [g['name'] for g in report['groups']] == ['VPN-Kinder'] and report['groups'][0]['local']
    # local users switched off: their sessions end
    cli.process(store, dict(settings, local=False), entries, now=NOW + 60, apply=lambda: 'OK', local=Local)
    assert store.resolve(['group:VPN-Kinder'])[0] == []


# ---------------------------------------------------------------- several domains, Entra ID

from lib import identity_entra  # noqa: E402

DOMAINS = [{'server': 'A', 'fqdn': 'intern.example.com', 'netbios': 'intern'}, {'server': 'B', 'fqdn': 'werk.example.net', 'netbios': 'werk'}]


def write(store, name, data):
    with open(store.path(name), 'w') as handle:
        json.dump(data, handle)


def test_same_name_in_two_domains(store):
    write(store, 'domains.json', DOMAINS)
    write(store, 'groups.json', {'chefs': {'name': 'Chefs', 'members': ['max@intern.example.com', 'eva@werk.example.net']}})
    store.save_local_groups({'vpn': {'name': 'VPN', 'members': ['max'], 'local': True}})
    spool(store, [event('max', '10.0.0.1'), event('max', '10.0.0.2', domain='WERK'), event('eva', '10.0.0.3', domain='WERK.EXAMPLE.NET'),
                  event('max', '10.0.0.4', domain='FOREIGN')])
    store.process(480, [], now=NOW)
    store.sync_local([{'user': 'max', 'address': '10.8.0.1', 'source': 'openvpn'}, {'user': 'max@werk.example.net', 'address': '10.8.0.2', 'source': 'openvpn'}], now=NOW)

    def who(*entries):
        return [x.split('/')[0] for x in store.resolve(list(entries))[0]]
    # the member of one domain is not the user with the same name in the other one; the VPN without a domain means the first
    assert who('group:Chefs') == ['10.0.0.1', '10.0.0.3', '10.8.0.1']
    assert who('user:max') == ['10.0.0.1', '10.0.0.2', '10.0.0.4', '10.8.0.1', '10.8.0.2']
    assert who('user:WERK\\Max') == who('user:max@werk.example.net') == ['10.0.0.2', '10.8.0.2']
    assert who('user:max@intern.example.com') == ['10.0.0.1', '10.8.0.1']
    # local groups are for local users
    assert who('group:VPN') == ['10.8.0.1']
    report = {x['address']: x for x in cli.sessions_report(store, [])['sessions']}
    assert report['10.0.0.2']['domain'] == 'werk.example.net' and report['10.0.0.3']['groups'] == ['Chefs'] and report['10.0.0.2']['groups'] == []
    # long and short name are the same logon, another domain is not
    spool(store, [event('max', '10.0.0.1', NOW + 10, domain='intern.example.com')])
    store.process(480, [], now=NOW + 10)
    assert store.sessions()['10.0.0.1']['first'] == NOW
    spool(store, [event('max', '10.0.0.1', NOW + 20, domain='WERK')])
    store.process(480, [], now=NOW + 20)
    assert store.sessions()['10.0.0.1']['first'] == NOW + 20 and who('group:Chefs') == ['10.0.0.3', '10.8.0.1']


def test_single_domain_with_unknown_short_name(store):
    """ no right to read the short name: with one directory it can only be this one """
    write(store, 'domains.json', [dict(DOMAINS[0], netbios='')])
    write(store, 'groups.json', {'chefs': {'name': 'Chefs', 'members': ['max@intern.example.com']}})
    spool(store, [event('max', '10.0.0.1')])
    store.process(480, [], now=NOW)
    assert store.resolve(['group:chefs'])[0] == ['10.0.0.1/32']


@pytest.mark.skipif(shutil.which('php') is None or 'ldap' in subprocess.run(['php', '-m'], capture_output=True, text=True).stdout.split(),
                    reason='php missing or with a real ldap extension')
def test_groups_of_two_directories(store, tmp_path):
    def server(host, base, netbios, **groups):
        return {'type': 'ldap', 'host': host, 'ldap_basedn': base, 'ldap_attr_user': 'sAMAccountName', 'ldap_urltype': 'TCP - Standard', 'netbios': netbios,
                'groups': {k: [{'samaccountname': x, 'userprincipalname': x + '@example.com'} for x in v] for k, v in groups.items()}}
    data = {'servers': {'A': server('dc-a', 'OU=x,DC=intern,DC=example,DC=com', 'INTERN', Chefs=['Max'], Buero=['Ina']),
                        'B': server('dc-b', 'dc=werk,dc=example,dc=net', 'WERK', Chefs=['Eva'], Lager=['Max'])},
            'config': '<opnsense><OPNsense><BergfriedIdentity><enabled>1</enabled><ldap_server>A,B</ldap_server></BergfriedIdentity><Bergfried><policies><policy><enabled>1</enabled>'
                      '<users>group:Chefs,group:WERK\\\\Chefs,group:Buero@intern.example.com,group:Lager,group:Nix,group:Cloud@entra</users></policy></policies></Bergfried></OPNsense></opnsense>'
                      .replace('\\\\', '\\')}

    def run(mode='sync'):
        (tmp_path / 'data.json').write_text(json.dumps(data))
        result = subprocess.run(['php', os.path.join(HERE, 'ldap_harness.php'), os.path.join(IDENTITY, 'scripts', 'bergfried', 'identity_groups.php'), store.base,
                                 str(tmp_path / 'data.json'), mode], capture_output=True, text=True)
        assert not result.stderr, result.stderr
        return json.loads(result.stdout)
    assert run()['status'] == 'ok'
    groups = store.groups()
    assert sorted(groups) == ['buero@intern.example.com', 'chefs', 'lager', 'nix', 'werk\\chefs']
    assert groups['chefs']['members'] == ['eva@example.com', 'eva@werk.example.net', 'max@example.com', 'max@intern.example.com']
    assert groups['werk\\chefs']['members'] == ['eva@example.com', 'eva@werk.example.net']
    assert groups['nix']['missing'] and 'error' not in groups['buero@intern.example.com']
    assert [(x['fqdn'], x['netbios']) for x in store.domains().known] == [('intern.example.com', 'intern'), ('werk.example.net', 'werk')]
    assert run('list')['groups'] == ['Buero@intern.example.com', 'Chefs@intern.example.com', 'Chefs@werk.example.net', 'Lager@werk.example.net']
    # one directory is down: its members stay, the others are read
    data['servers']['B']['down'] = True
    data['servers']['A']['groups']['Chefs'] = [{'samaccountname': 'neu'}]
    result = run()
    assert result['status'] == 'error' and result['message'].startswith('B: ')
    groups = store.groups()
    assert groups['chefs']['members'] == ['eva@werk.example.net', 'neu@intern.example.com'] and 'not reachable' in groups['chefs']['error']
    assert groups['lager']['members'] == ['max@werk.example.net'] and store.domains().known[1]['netbios'] == 'werk'


class Graph:
    """ answers of Microsoft """
    def __init__(self):
        self.asked = []
        self.broken = False

    def __call__(self, request, timeout=30):
        url = request.full_url
        self.asked.append(url)
        if 'oauth2' in url:
            assert b'client_secret=s%26cret' in request.data and '/contoso.com/' in url
            return {'access_token': 'T'}
        assert request.headers['Authorization'] == 'Bearer T'
        if self.broken:
            raise identity_entra.EntraError('Microsoft can not be reached')
        if 'transitiveMembers' in url:
            if 'page2' in url:
                return {'value': [{'userPrincipalName': 'Eva@contoso.com', 'accountEnabled': True}]}
            return {'value': [{'userPrincipalName': 'max@contoso.com', 'onPremisesSamAccountName': 'Max', 'onPremisesDomainName': 'intern.example.com'},
                              {'userPrincipalName': 'gone@contoso.com', 'accountEnabled': False}],
                    '@odata.nextLink': identity_entra.GRAPH + '/groups/x/transitiveMembers?page2'}
        for name, count in (('Marketing', 1), ('Double', 2), ("O%27%27Neil", 1)):
            if "displayName+eq+%27" + name + "%27" in url:
                return {'value': [{'id': 'ID%d' % i, 'displayName': name} for i in range(count)]}
        return {'value': [{'displayName': 'b'}, {'displayName': 'A'}]} if 'filter' not in url else {'value': []}


def test_entra_groups(store):
    write(store, 'domains.json', DOMAINS[:1])
    write(store, 'groups.json', {'marketing': {'name': 'Marketing', 'members': [], 'missing': True, 'error': 'group not found in the directory'},
                                 'nowhere': {'name': 'Nowhere', 'members': [], 'missing': True, 'error': 'group not found in the directory'}})
    graph, config = Graph(), {'enabled': True, 'tenant': 'contoso.com', 'client': 'c', 'secret': 's&cret'}
    entries = [('group:Marketing', 'user:x'), ('group:Double@entra', "group:O'Neil"), ('group:Nowhere', 'group:Sales@intern.example.com')]
    assert 'have this name' in cli.sync_entra(store, entries, config, identity_entra.Entra(config, graph))['message']
    groups = store.entra_groups()
    assert sorted(groups) == ['double@entra', 'marketing', 'nowhere', "o'neil"]
    assert groups['marketing']['members'] == ['eva@contoso.com', 'max@contoso.com', 'max@intern.example.com'] and groups['marketing']['id'] == 'id0'
    merged = store.groups()
    assert 'error' not in merged['marketing'] and merged['nowhere']['missing']
    # a logon at the domain controller counts for the group in the cloud
    spool(store, [event('max', '10.0.0.1')])
    store.process(480, [], now=NOW)
    assert store.resolve(['group:Marketing']) == (['10.0.0.1/32'], [])
    # Microsoft does not answer: the members stay
    graph.broken = True
    assert cli.sync_entra(store, entries, config, identity_entra.Entra(config, graph))['status'] == 'error'
    assert store.resolve(['group:Marketing'])[0] == ['10.0.0.1/32'] and store.groups()['marketing']['error']
    # switched off: nothing is left
    assert cli.sync_entra(store, entries, dict(config, enabled=False)) == {'status': 'disabled'} and store.entra_groups() == {}


def test_entra_token_stays_at_microsoft():
    entra = identity_entra.Entra({'tenant': 't', 'client': 'c', 'secret': 's'}, lambda r, timeout=30: {'access_token': 'T'})
    with pytest.raises(identity_entra.EntraError):
        entra.get('https://evil.example/v1.0/groups')


def test_group_list():
    config = {'enabled': True, 'tenant': 'contoso.com', 'client': 'c', 'secret': 's&cret'}
    result = cli.group_list(config, identity_entra.Entra(config, Graph()), {'groups': ['Chefs'], 'message': ''})
    assert result == {'status': 'ok', 'groups': ['Chefs', 'A@entra', 'b@entra'], 'message': ''}


def test_secret_not_in_template():
    import jinja2
    folder = os.path.join(IDENTITY, 'service', 'templates', 'OPNsense', 'BergfriedIdentity')
    text = jinja2.Environment(extensions=['jinja2.ext.do']).from_string(open(os.path.join(folder, 'identity.json')).read()).render(
        OPNsense={'BergfriedIdentity': {'enabled': '1', 'entra_secret': 'geheim', 'entra_client': 'c'}})
    assert json.loads(text) == {'enabled': '1', 'entra_client': 'c'}


def test_policy_users_field_is_a_list():
    """ the tokenizer of the policy dialog needs a list field (a text field broke the dialog) """
    xml = open(os.path.join(BERGFRIED, 'mvc', 'app', 'models', 'OPNsense', 'Bergfried', 'Bergfried.xml')).read()
    assert '<users type="CSVListField">' in xml and '<MaskPerItem>Y</MaskPerItem>' in xml


@pytest.mark.skipif(shutil.which('php') is None, reason='php not installed')
def test_groups_of_security_policies_are_synchronised():
    """ groups in the tab "Security policies" are read from the directory too """
    source = open(os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried', 'identity_groups.php')).read()
    function = source[source.index('function used_groups'):source.index('$mode = $argv[1]')]
    xml = ('<opnsense><OPNsense><Bergfried><policies><policy><enabled>1</enabled><users>group:Marketing,user:max</users></policy>'
           '<policy><enabled>0</enabled><users>group:Off</users></policy></policies>'
           '<security><policy><enabled>1</enabled><users>group:Mitarbeiter</users></policy></security></Bergfried>'
           '<BergfriedDlp><rules><rule><enabled>1</enabled><users>group:Lager</users><users_exempt>group:Buchhaltung,user:x</users_exempt></rule></rules></BergfriedDlp></OPNsense></opnsense>')
    result = subprocess.run(['php', '-r', function + " echo json_encode(used_groups(simplexml_load_string('%s')));" % xml],
                            capture_output=True, text=True)
    assert json.loads(result.stdout) == {'marketing': 'Marketing', 'mitarbeiter': 'Mitarbeiter', 'lager': 'Lager', 'buchhaltung': 'Buchhaltung'}, result.stdout + result.stderr


def test_logon_page(tmp_path):
    """ sign-ins at the logon page of the web application firewall, each only once and not listed as an agent """
    store = IdentityStore(str(tmp_path / 'identity'))
    file = tmp_path / 'logons.jsonl'
    now = time.time()
    file.write_text(json.dumps({'time': now, 'user': 'max@example.com', 'ip': '192.168.1.5'}) + '\nbroken\n')
    assert store.read_logon_page(str(file)) == 1 and store.read_logon_page(str(file)) == 0
    assert store.read_logon_page(str(tmp_path / 'missing')) == 0
    assert store.process(480, [], now=now + 1) == 1
    session = store.sessions()['192.168.1.5']
    assert (session['user'], session['domain'], session['dc']) == ('max', 'example.com', 'logon page') and store.agents() == {}
