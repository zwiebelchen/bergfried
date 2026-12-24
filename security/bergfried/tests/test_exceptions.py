"""
Exceptions made from an entry of the event log, with the original classes of OPNsense
"""
import json
import os
import subprocess
import xml.etree.ElementTree as ET

import pytest

from test_central import HERE, config, tree  # noqa: F401
from test_compiler import CONFIG, render
from lib.backends.pf import allowed_networks, without
from lib.compiler import compile_policy

INBOUND = '<policies><policy uuid="11111111-1111-4111-8111-111111111111"><enabled>1</enabled><traffic>inbound</traffic><action>block</action></policy></policies>'


def test_tables():
    allowed = allowed_networks(['198.51.100.7', '203.0.113.0/24', '2001:db8::1', 'nonsense', '198.51.100.7/32'])
    assert [str(x) for x in allowed] == ['198.51.100.7/32', '203.0.113.0/24', '2001:db8::1/128']
    entries = ['198.51.100.0/24', '198.51.100.7', '198.51.100.7/32', '203.0.113.9', '203.0.112.0/22', '2001:db8::1', '2001:db8::/32']
    # what is the same or smaller goes, what is larger gets a hole
    assert without(entries, allowed) == ['198.51.100.0/24', '203.0.112.0/22', '2001:db8::/32', '!198.51.100.7/32', '!203.0.113.0/24', '!2001:db8::1/128']
    assert without(entries, []) == entries


def test_compiled(tmp_path):
    compile_policy(render(tmp_path, CONFIG.replace('<general>', '<general><allow_addresses>198.51.100.7</allow_addresses>')), str(tmp_path / 'state'))
    rules = json.loads((tmp_path / 'state/pf_rules.json').read_text())['rules']
    assert {x['rule']['type']: (tmp_path / 'state/tables' / (x['table'] + '.txt')).read_text().split() for x in rules} == {
        # a policy that lets something pass keeps its address
        'pass': ['192.0.2.0/24', '198.51.100.7/32', '2001:db8::/32'], 'block': ['192.0.2.0/24', '!198.51.100.7/32']}


@pytest.fixture
def firewall(tree, tmp_path):  # noqa: F811
    path = tmp_path / 'config.xml'
    path.write_text(config().replace('<policies/>', INBOUND))

    def call(command, **event):
        out = subprocess.run(['php', os.path.join(HERE, 'remote_harness.php'), str(tree), str(tmp_path), command, json.dumps(event)], capture_output=True, text=True)
        assert out.stdout.startswith('{'), out.stdout + out.stderr
        return json.loads(out.stdout)
    call.text = lambda name: ET.parse(path).getroot().findtext('./OPNsense/' + name) or ''
    call.revision = lambda: ET.parse(path).getroot().findtext('./revision/description') or ''
    return call


@pytest.mark.skipif(not os.environ.get('OPNSENSE_CORE'), reason='OPNSENSE_CORE missing')
def test_plan(firewall):
    def plan(**event):
        result = firewall('plan', **dict({'action': 'block', 'src': '192.168.1.5', 'dst': '198.51.100.7'}, **event))
        return result['kind'], result['value'], result['threat']
    assert plan(layer='dns', dst='Ads.Example.com.') == ('domain', 'ads.example.com', False)
    assert plan(layer='sni', dst='bad.example', policy='Threat protection: botnet and malware') == ('domain', 'bad.example', True)
    # without a server name there is only the address, that would allow far too much
    assert plan(layer='sni')[0] == 'none' and plan(layer='dns', dst='com')[0] == 'none' and plan(layer='dns', dst='a.example,*.com')[0] == 'none'
    # the address outside, whoever has begun
    assert plan(layer='pf', policy_uuid='bergfried-threat-out') == ('address', '198.51.100.7', True)
    assert plan(layer='pf', policy_uuid='bergfried-threat-in', src='203.0.113.4') == ('address', '203.0.113.4', True)
    assert plan(layer='pf', policy_uuid='11111111-1111-4111-8111-111111111111', src='203.0.113.4') == ('address', '203.0.113.4', False)
    assert plan(layer='dpi', policy_uuid='x')[0] == 'address'
    # the DNS enforcement has exceptions for clients, and what was let pass needs none
    assert plan(layer='pf', detail='bergfried_enf_dot')[0] == 'none' and plan(layer='pf', policy_uuid='x', action='pass')[0] == 'none'
    assert plan(layer='url', policy='Fake sign-in pages', action='alert', dst='login.example.com') == ('site', 'login.example.com', True)
    assert [plan(layer=x)[0] for x in ('url', 'ips', 'av', 'dlp', 'incident', 'quarantine')] == ['hint'] * 4 + ['none'] * 2


@pytest.mark.skipif(not os.environ.get('OPNSENSE_CORE'), reason='OPNSENSE_CORE missing')
def test_add(firewall):
    ads = {'layer': 'dns', 'action': 'block', 'dst': 'ads.example.com'}
    assert firewall('exception', **ads)['result'] == 'saved' and 'ads.example.com' in firewall.revision()
    # twice is once, and the names below are a choice
    firewall('exception', **ads)
    assert firewall('exception-wide', **ads)['value'] == '*.ads.example.com'
    assert firewall.text('Bergfried/general/allowlist') == 'ads.example.com,*.ads.example.com'
    for address in ('198.51.100.7', '2001:db8::7'):
        assert firewall('exception', layer='pf', action='block', policy_uuid='bergfried-threat-out', dst=address)['result'] == 'saved'
    assert firewall.text('Bergfried/general/allow_addresses') == '198.51.100.7,2001:db8::7'
    assert firewall('exception', layer='url', policy='Fake sign-in pages', action='block', dst='login.example.com')['result'] == 'saved'
    assert firewall.text('BergfriedHtmlFilter/exempt') == 'login.example.com'
    before = firewall.revision()
    assert firewall('exception', layer='ips', action='block', dst='198.51.100.7')['result'] == 'failed' and firewall.revision() == before
