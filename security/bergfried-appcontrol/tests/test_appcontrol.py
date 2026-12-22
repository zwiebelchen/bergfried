"""
Tests for the application provider (app:), needs the Bergfried core from the
same repository (security/bergfried).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APPCONTROL = os.path.join(HERE, '..', 'src', 'opnsense')
BERGFRIED = os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense')
sys.path.insert(0, os.path.join(BERGFRIED, 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))

import lib.providers  # noqa: E402
lib.providers.__path__.append(os.path.join(APPCONTROL, 'scripts', 'bergfried', 'lib', 'providers'))

from lib.compiler import compile_policy  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from test_compiler import render  # noqa: E402

DATA = os.path.join(APPCONTROL, 'data', 'bergfried')
SHARED_INFRA = ['amazonaws.com', 'cloudfront.net', 'googleapis.com', 'gstatic.com', 'google.com',
                'microsoft.com', 'apple.com', 'akamaized.net', 'fastly.net', 'cloudflare.com']

POLICY = """
<opnsense><OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <policies>
    <policy uuid="dddddddd-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>app:tiktok,app:steam,app:doesnotexist</selectors>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
"""


def test_catalog_consistent():
    catalog = json.load(open(os.path.join(DATA, 'catalog', 'app.json')))
    assert catalog['prefix'] == 'app'
    assert set(catalog['items']) == set(catalog['groups'])
    for key in catalog['items']:
        path = os.path.join(DATA, 'apps', '%s.txt' % key)
        lines = [x.strip() for x in open(path) if x.strip()]
        assert lines, key
        for entry in lines:
            assert entry.lstrip('*.') not in SHARED_INFRA, '%s blocks shared infrastructure %s' % (key, entry)


def test_app_policy(tmp_path, monkeypatch):
    monkeypatch.setenv('BERGFRIED_APP_DATA', DATA)
    status, _ = compile_policy(render(tmp_path, POLICY), str(tmp_path / 'state'),
                               dns_resolver=NetworkResolver({}))
    item = list(status['policies'].values())[0]
    assert item['layers'] == ['dns']
    assert any('app:doesnotexist: unknown selector' in w for w in item['warnings'])
    dns = json.loads((tmp_path / 'state' / 'dns_policies.json').read_text())
    names = sorted(f['name'] for f in dns['policies'][0]['domain_files'])
    assert names == ['app:steam', 'app:tiktok']
    assert dns['policies'][0]['source_nets'] == []


def test_apps_in_sni_layer(tmp_path, monkeypatch):
    monkeypatch.setenv('BERGFRIED_APP_DATA', DATA)
    monkeypatch.setenv('BERGFRIED_SURICATA_RULES', str(tmp_path / 'bergfried.rules'))
    xml = POLICY.replace('<general><enabled>1</enabled></general>',
                         '<general><enabled>1</enabled><sni_layer>1</sni_layer></general>')
    status, _ = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    item = list(status['policies'].values())[0]
    assert item['layers'] == ['dns', 'sni']
    rules = (tmp_path / 'bergfried.rules').read_text()
    assert 'tls.sni; dotprefix; content:".tiktok.com"; endswith; nocase;' in rules
    assert 'quic.sni; dotprefix; content:".steampowered.com"; endswith; nocase;' in rules


def test_telegram_networks(tmp_path, monkeypatch):
    """ Telegram connects to fixed addresses without DNS: its official networks go to pf as well """
    monkeypatch.setenv('BERGFRIED_APP_DATA', DATA)
    xml = POLICY.replace('app:tiktok', 'app:telegram')
    status, _ = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    item = list(status['policies'].values())[0]
    assert 'pf' in item['layers'] and 'dns' in item['layers']
    nets = open(os.path.join(DATA, 'apps', 'telegram.net')).read()
    assert '149.154.160.0/20' in nets and '2001:67c:4e8::/48' in nets


def test_steer_networks_never_block(tmp_path, monkeypatch):
    """ networks shared by Microsoft 365: used for routing, not for blocking """
    monkeypatch.setenv('BERGFRIED_APP_DATA', DATA)
    xml = POLICY.replace('app:tiktok,app:steam,app:doesnotexist', 'app:teams')
    compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    assert json.loads((tmp_path / 'state' / 'pf_rules.json').read_text())['rules'] == []
    xml = xml.replace('<action>block</action>', '<action>pass</action><gateway>WAN2</gateway>')
    status, _ = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    rule = json.loads((tmp_path / 'state' / 'pf_rules.json').read_text())['rules'][0]
    assert rule['rule']['gateway'] == 'WAN2'
    assert '52.112.0.0/14' in (tmp_path / 'state' / 'tables' / ('%s.txt' % rule['table'])).read_text()
    assert list(status['policies'].values())[0]['warnings'] == []
