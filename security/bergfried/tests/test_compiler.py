"""
Tests for the Bergfried policy compiler, run with:
    python3 -m pytest security/bergfried/tests
They need no OPNsense: the template is rendered with plain jinja2 from a
config.xml snippet, the same way configd does it.
"""
import collections
import json
import os
import sys
import xml.etree.ElementTree as ET

import jinja2
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'src', 'opnsense')
sys.path.insert(0, os.path.join(SRC, 'scripts', 'bergfried'))

from lib.compiler import compile_policy  # noqa: E402
from lib.backends.pf import table_name  # noqa: E402

CONFIG = """
<opnsense>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<OPNsense><Bergfried version="0.1.0">
  <general><enabled>1</enabled><log_default>1</log_default></general>
  <objects>
    <object uuid="11111111-aaaa-bbbb-cccc-000000000001">
      <enabled>1</enabled><name>Streaming</name><category>Media</category>
      <networks>192.0.2.0/24,2001:db8::/32,198.51.100.7</networks>
      <domains>*.example.com,example.org</domains>
    </object>
    <object uuid="11111111-aaaa-bbbb-cccc-000000000002">
      <enabled>0</enabled><name>Disabled</name><networks>203.0.113.0/24</networks>
    </object>
  </objects>
  <policies>
    <policy uuid="22222222-aaaa-bbbb-cccc-000000000002">
      <enabled>1</enabled><sequence>20</sequence><action>block</action><traffic>inbound</traffic>
      <interfaces>wan</interfaces><ipprotocol>inet</ipprotocol><network>any</network>
      <selectors>custom:11111111-aaaa-bbbb-cccc-000000000001,country:DE</selectors>
      <log>1</log><description>Inbound test</description>
    </policy>
    <policy uuid="22222222-aaaa-bbbb-cccc-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>pass</action><traffic>outbound</traffic>
      <interfaces>lan,opt1</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>custom:11111111-aaaa-bbbb-cccc-000000000001,custom:11111111-aaaa-bbbb-cccc-000000000002</selectors>
      <log>0</log>
    </policy>
    <policy uuid="22222222-aaaa-bbbb-cccc-000000000003">
      <enabled>0</enabled><sequence>5</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>custom:11111111-aaaa-bbbb-cccc-000000000002</selectors><log>1</log>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
"""


def traverse(node):
    """ copy of the relevant part of configd modules/config.py """
    item = collections.OrderedDict()
    if len(list(node)) == 0:
        return node.text
    for child in node:
        content = traverse(child)
        if isinstance(content, collections.OrderedDict):
            for key in child.attrib:
                content['@%s' % key] = child.attrib[key]
        if child.tag in item:
            if not isinstance(item[child.tag], list):
                item[child.tag] = [item[child.tag]]
            if content is not None:
                item[child.tag].append(content)
        elif content is not None:
            item[child.tag] = content
    return item


def render(tmp_path, xml=CONFIG):
    # same environment as configd (modules/template.py)
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(SRC, 'service', 'templates')),
                             trim_blocks=True, extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    data = traverse(ET.fromstring(xml))
    output = env.get_template('OPNsense/Bergfried/policy.json').render(data)
    filename = tmp_path / 'policy.json'
    filename.write_text(output)
    return str(filename)


def test_template_renders_valid_json(tmp_path):
    data = json.loads(open(render(tmp_path)).read())
    assert data['bergfried']['general']['enabled'] == '1'
    assert len(data['bergfried']['policies']['policy']) == 3
    assert data['interfaces']['lan'] == {'if': 'vtnet1', 'ipaddr': '192.168.40.1', 'subnet': '24',
                                         'ipaddrv6': '', 'subnetv6': ''}


def test_compile(tmp_path):
    state = tmp_path / 'state'
    status, _ = compile_policy(render(tmp_path), str(state))
    rules = json.loads((state / 'pf_rules.json').read_text())['rules']

    # sorted by sequence, disabled policy skipped
    assert [r['uuid'][-1] for r in rules] == ['1', '2']
    outbound, inbound = rules[0], rules[1]

    assert outbound['rule']['type'] == 'pass'
    assert outbound['rule']['from'] == 'lan'
    assert outbound['rule']['to'] == '<%s>' % outbound['table']
    assert outbound['rule']['interface'] == 'lan,opt1'
    assert outbound['rule']['statetype'] == 'keep'
    assert outbound['rule']['log'] is False

    assert inbound['rule']['from'] == '<%s>' % inbound['table']
    assert 'to' in inbound['rule'] and inbound['rule']['to'] == ''
    assert 'statetype' not in inbound['rule']

    # disabled object contributes nothing, IPv6 filtered for inet
    table_out = (state / 'tables' / ('%s.txt' % outbound['table'])).read_text().split()
    assert table_out == ['192.0.2.0/24', '198.51.100.7/32', '2001:db8::/32']
    table_in = (state / 'tables' / ('%s.txt' % inbound['table'])).read_text().split()
    assert table_in == ['192.0.2.0/24', '198.51.100.7/32']

    warnings = status['policies'][inbound['uuid']]['warnings']
    assert any('country:DE' in w for w in warnings)
    assert any('only enforced by DNS for outbound' in w for w in warnings)
    assert status['policies'][inbound['uuid']]['layers'] == ['pf']
    assert status['active'] == 2


def test_single_items_and_disable(tmp_path):
    xml = CONFIG.replace('<enabled>1</enabled><log_default>', '<enabled>0</enabled><log_default>')
    state = tmp_path / 'state'
    compile_policy(render(tmp_path), str(state))  # first a full set ...
    status, _ = compile_policy(render(tmp_path, xml), str(state))  # ... then disabled
    assert status['active'] == 0
    assert json.loads((state / 'pf_rules.json').read_text())['rules'] == []
    assert os.listdir(state / 'tables') == []


def test_table_name_fits_pf():
    name = table_name({'uuid': '22222222-aaaa-bbbb-cccc-000000000001'})
    assert len(name) < 32 and name.startswith('bergfried_')
    assert name != table_name({'uuid': '22222222-aaaa-bbbb-cccc-000000000002'})


def test_missing_policy_file(tmp_path):
    status, _ = compile_policy(str(tmp_path / 'missing.json'), str(tmp_path / 'state'))
    assert status['active'] == 0


def test_merge_table_with_own_networks(tmp_path):
    from lib.backends.pf import merge_table
    base = tmp_path / 'base.txt'
    base.write_text('192.0.2.0/24\n206.168.0.0/16\n')
    exclude = tmp_path / 'exclude.txt'
    exclude.write_text('206.168.212.0/22\n206.168.212.1/32\n\n')
    out = tmp_path / 'out.pf'
    merge_table(str(base), str(exclude), str(out))
    assert out.read_text().split() == ['192.0.2.0/24', '206.168.0.0/16', '!206.168.212.0/22', '!206.168.212.1/32']
    merge_table(str(base), str(exclude), str(out), protect=False)
    assert out.read_text().split() == ['192.0.2.0/24', '206.168.0.0/16']
    merge_table(str(base), str(tmp_path / 'missing.txt'), str(out))  # before the first filter reload
    assert out.read_text().split() == ['192.0.2.0/24', '206.168.0.0/16']


def test_protect_local_setting(tmp_path):
    state = tmp_path / 'state'
    compile_policy(render(tmp_path), str(state))
    compiled = json.loads((state / 'pf_rules.json').read_text())
    assert compiled['protect_local'] is True
    assert all(r['pf_file'].endswith('.pf') for r in compiled['rules'])
    xml = CONFIG.replace('<log_default>1</log_default>', '<log_default>1</log_default><protect_local>0</protect_local>')
    compile_policy(render(tmp_path, xml), str(state))
    assert json.loads((state / 'pf_rules.json').read_text())['protect_local'] is False
