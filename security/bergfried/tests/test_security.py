"""
Security policies: one policy for a group of clients, one action per
application. OPNSENSE_CORE (checkout of opnsense/core) lets the original
DNSBL of OPNsense decide who may resolve what.
"""
import importlib.util
import ipaddress
import json
import os
import re
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

import lib.providers  # noqa: E402
import lib.backends  # noqa: E402
from lib.apppolicy import parse_entries, pipe_name  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.learn import missing_names  # noqa: E402
from test_compiler import render  # noqa: E402

PLUGINS = os.path.join(HERE, '..', '..')
CORE = os.environ.get('OPNSENSE_CORE', '')
STAFF = 'aaaaaaaa-0000-0000-0000-00000000000a'
TRAINEES = 'aaaaaaaa-0000-0000-0000-00000000000b'
CONFIG = """
<opnsense>
<interfaces>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
  <opt1><if>vtnet2</if><ipaddr>192.168.50.1</ipaddr><subnet>24</subnet></opt1>
</interfaces>
<OPNsense>
<TrafficShaper><pipes>
  <pipe uuid="cccccccc-0000-0000-0000-000000000001"><number>10000</number><enabled>1</enabled><bandwidth>5000</bandwidth>
    <description>Bergfried: Mitarbeiter, app:youtube, upload</description><origin>Bergfried</origin></pipe>
  <pipe uuid="cccccccc-0000-0000-0000-000000000002"><number>10001</number><enabled>1</enabled><bandwidth>5000</bandwidth>
    <description>Bergfried: Mitarbeiter, app:youtube, download</description><origin>Bergfried</origin></pipe>
</pipes></TrafficShaper>
<IDS><general><enabled>1</enabled><mode>netmap</mode><interfaces>lan,opt1</interfaces></general></IDS>
<BergfriedDpi><enabled>1</enabled></BergfriedDpi>
<Bergfried>
  <general><enabled>1</enabled><sni_layer>1</sni_layer></general>
  <security>
    <policy uuid="%s"><enabled>1</enabled><sequence>10</sequence><name>Mitarbeiter</name><interfaces>lan</interfaces>
      <network>lan</network>
      <entries>app:teams=allow,app:sharepoint=allow,app:dropbox=block,app:anydesk=block,app:youtube=limit:5000:all,dpi:bittorrent=block,dpi:unknown=inspect</entries>
    </policy>
    <policy uuid="%s"><enabled>1</enabled><sequence>20</sequence><name>Azubis</name><interfaces>opt1</interfaces>
      <network>opt1</network><entries>app:youtube=block,app:chat=nonsense</entries></policy>
  </security>
  <policies>
    <policy uuid="aaaaaaaa-0000-0000-0000-00000000000c"><enabled>1</enabled><sequence>100</sequence><action>block</action>
      <traffic>outbound</traffic><interfaces>lan,opt1</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>app:teams</selectors><description>No Teams</description></policy>
  </policies>
</Bergfried></OPNsense></opnsense>
""" % (STAFF, TRAINEES)


@pytest.fixture
def compiled(tmp_path, monkeypatch):
    paths = []
    for plugin in ('bergfried-appcontrol', 'bergfried-dpi'):
        for package, name in ((lib.providers, 'providers'), (lib.backends, 'backends')):
            path = os.path.join(PLUGINS, plugin, 'src', 'opnsense', 'scripts', 'bergfried', 'lib', name)
            if os.path.isdir(path):
                package.__path__.append(path)
                paths.append((package, path))
    data = os.path.join(PLUGINS, 'bergfried-%s', 'src', 'opnsense', 'data', 'bergfried')
    monkeypatch.setenv('BERGFRIED_APP_DATA', data % 'appcontrol')
    monkeypatch.setenv('BERGFRIED_DPI_DATA', data % 'dpi')
    monkeypatch.setattr('lib.apppolicy.CATALOG_DIRS', [os.path.join(data % x, 'catalog') for x in ('appcontrol', 'dpi')])
    monkeypatch.setenv('BERGFRIED_DPID_CONF', str(tmp_path / 'dpid.conf'))
    monkeypatch.setenv('BERGFRIED_DPID_RC_CONF', str(tmp_path / 'rc'))
    monkeypatch.setenv('BERGFRIED_DPID_RC', '')
    monkeypatch.setenv('BERGFRIED_SURICATA_RULES', str(tmp_path / 'bergfried.rules'))

    def run(xml=CONFIG):
        filename = render(tmp_path, xml)
        policy = load_policy(filename)
        status, _ = compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver(policy['interfaces']))
        rules = json.loads((tmp_path / 'state' / 'pf_rules.json').read_text())['rules']
        return policy, status, {x['rule']['descr'][len('Bergfried: '):]: x['rule'] for x in rules}
    yield run, tmp_path
    for package, path in paths:
        package.__path__.remove(path)
    for name in ('lib.providers.app', 'lib.providers.dpi', 'lib.providers.dpicat', 'lib.backends.dpi'):
        sys.modules.pop(name, None)


def test_entries():
    assert parse_entries('app:teams=allow,app:youtube=limit:5000:client,dpi:ssh=route:WAN2,x=block,app:a=limit::all') == [
        ('app:teams', 'allow', {'kbit': 0, 'per_client': False, 'gateway': ''}),
        ('app:youtube', 'limit', {'kbit': 5000, 'per_client': True, 'gateway': ''}),
        ('dpi:ssh', 'route', {'kbit': 0, 'per_client': False, 'gateway': 'WAN2'})]
    assert pipe_name('Mitarbeiter', 'app:youtube', 'upload') in CONFIG


def test_employees(compiled):
    run, tmp_path = compiled
    policy, status, rules = run()
    lines = {x['entry']: x for x in status['security'][STAFF]}
    assert list(lines) == ['app:teams=allow', 'app:sharepoint=allow', 'app:dropbox=block', 'app:anydesk=block',
                           'app:youtube=limit', 'dpi:bittorrent=block', 'dpi:unknown=inspect']
    # every line works on the layers it needs
    assert lines['app:dropbox=block']['layers'] == ['dns', 'sni']
    assert lines['app:anydesk=block']['layers'] == ['dns', 'sni', 'dpi']
    assert 'pf' in lines['app:youtube=limit']['layers'] and lines['dpi:unknown=inspect']['layers'] == ['dpi']
    # the bandwidth limit uses the pipes, for these clients only
    youtube = rules['Mitarbeiter: YouTube']
    assert youtube['type'] == 'pass' and youtube['from'] == 'lan' and youtube['interface'] == 'lan'
    assert (youtube['shaper1'], youtube['shaper2']) == ('cccccccc-0000-0000-0000-000000000001',
                                                        'cccccccc-0000-0000-0000-000000000002')
    assert rules['Mitarbeiter: Microsoft Teams']['type'] == 'pass' and 'shaper1' not in rules['Mitarbeiter: Microsoft Teams']
    dpid = [x.split() for x in (tmp_path / 'dpid.conf').read_text().splitlines() if '192.168.40.0/24' in x and 'exclude' not in x]
    assert [(x[0], x[3]) for x in dpid] == [('pass', 'teams,teamscall'), ('rule', 'anydesk'), ('rule', 'bittorrent'),
                                            ('watch', 'unknown')]
    # the trainees: unknown actions are ignored
    assert [x['entry'] for x in status['security'][TRAINEES]] == ['app:youtube=block']


def test_server_names(compiled):
    run, tmp_path = compiled
    run()
    rules = (tmp_path / 'bergfried.rules').read_text().splitlines()
    # an exception for the employees, because "No Teams" blocks everyone
    assert any(x.startswith('pass tls [192.168.40.0/24] any') and 'teams.microsoft.com' in x for x in rules)
    assert any(x.startswith('drop tls any any') and 'teams.microsoft.com' in x for x in rules)
    # nobody blocks SharePoint: no pass rule, it would switch off the intrusion detection for it
    assert not any('sharepoint' in x for x in rules)


def test_missing_pipe(compiled):
    run, tmp_path = compiled
    policy, status, rules = run(CONFIG.replace('Mitarbeiter, app:youtube, download', 'renamed'))
    line = [x for x in status['security'][STAFF] if x['entry'] == 'app:youtube=limit'][0]
    assert any('pipe' in x for x in line['warnings'])


def test_names_outside_the_cache(compiled):
    """ names of a DNSBL policy are never cached, the firewall asks for them itself """
    run, tmp_path = compiled
    run()
    found = missing_names(str(tmp_path / 'state'), ['www.youtube.com. 60 IN A 8.8.4.4'],
                          {'www.youtube.com', 'rr1.googlevideo.com', 'example.org'})
    assert found == {'rr1.googlevideo.com'}


def dnsbl_of_opnsense(tmp_path):
    """ the original classes, fed by the Bergfried handler like update_blocklist() does """
    path = os.path.join(CORE, 'src', 'opnsense', 'scripts', 'unbound', 'blocklists', '__init__.py')
    for name in ('requests', 'ujson'):
        if importlib.util.find_spec(name) is None:
            sys.modules[name] = json if name == 'ujson' else types.ModuleType(name)
    spec = importlib.util.spec_from_file_location('opn_blocklists', path, submodule_search_locations=[os.path.dirname(path)])
    package = importlib.util.module_from_spec(spec)
    sys.modules['opn_blocklists'] = package
    spec.loader.exec_module(package)
    own = os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'unbound', 'blocklists', 'bergfried_bl.py')
    spec = importlib.util.spec_from_file_location('opn_blocklists.bergfried_bl', own)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.BERGFRIED_DNS_POLICIES = str(tmp_path / 'state' / 'dns_policies.json')
    parser = package.BlocklistParser.__new__(package.BlocklistParser)
    parser.handlers = [module.BergfriedBlocklistHandler()]
    policies, lists = parser._get_policies(), parser._get_blocklists()

    def allowed(client, domain):
        """ same steps as DNSBL.policy_match in lib/dnsbl.py """
        sub = domain
        while True:
            for policy_id in policies:
                for item in lists.get(sub, {}).get(policy_id, []):
                    if sub != domain and not item.get('wildcard'):
                        continue
                    policy = policies[policy_id]
                    nets = policy['source_nets']
                    if nets and not any(ipaddress.ip_address(client) in ipaddress.ip_network(x) for x in nets):
                        continue
                    return bool(policy['passlist'] and re.match(policy['passlist'], domain, re.IGNORECASE))
            if '.' not in sub:
                return True
            sub = sub.split('.', 1)[1]
    return allowed


@pytest.mark.skipif(not CORE, reason='OPNSENSE_CORE not set')
def test_who_may_resolve_what(compiled):
    run, tmp_path = compiled
    run()
    allowed = dnsbl_of_opnsense(tmp_path)
    staff, trainee, other = '192.168.40.20', '192.168.50.20', '10.1.1.1'
    assert allowed(staff, 'teams.microsoft.com') and not allowed(trainee, 'teams.microsoft.com')
    assert not allowed(other, 'eu.teams.microsoft.com')
    assert allowed('127.0.0.1', 'teams.microsoft.com')
    assert not allowed(staff, 'www.dropbox.com') and allowed(trainee, 'www.dropbox.com')
    assert allowed(staff, 'www.youtube.com') and not allowed(trainee, 'www.youtube.com')
    assert allowed(staff, 'example.org')
