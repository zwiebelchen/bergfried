"""
Tests for the DNS enforcement (lib/enforce.py): port rules for the firewall
hook and the virtual policy for canary domains. Blocking of DoH servers by
list is tested with os-bergfried-webfilter.
"""
import json
import os
import subprocess

from test_compiler import render
from lib.compiler import compile_policy
from lib.config import load_policy
from lib.enforce import CANARY_DOMAINS, VIRTUAL_UUID

HERE = os.path.dirname(os.path.abspath(__file__))
FIREWALL_INC = os.path.join(HERE, '..', 'src', 'etc', 'inc', 'plugins.inc.d', 'bergfried.inc')

CONFIG = """
<opnsense>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
  <opt1><if>vtnet2</if><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></opt1>
</interfaces>
<OPNsense>
<Bergfried>
  <general><enabled>1</enabled></general>
  <enforce>
    <enabled>1</enabled><interfaces>lan,opt1</interfaces><exclude>192.168.40.2,opt1ip</exclude>
    <redirect_dns>1</redirect_dns><block_dot>1</block_dot><block_doh>none</block_doh>
    <block_quic>1</block_quic><canary>1</canary><strip_https>1</strip_https>
  </enforce>
</Bergfried>
<BergfriedEncDns><enabled>1</enabled></BergfriedEncDns>
</OPNsense>
</opnsense>
"""


def test_virtual_policy(tmp_path):
    policy = load_policy(render(tmp_path, CONFIG))
    virtual = [x for x in policy['policies'] if x['uuid'] == VIRTUAL_UUID]
    assert len(virtual) == 1
    assert virtual[0]['selectors'] == ['enforce:canary']
    assert virtual[0]['action'] == 'reject' and virtual[0]['interfaces'] == ['lan', 'opt1']
    assert virtual[0]['origin'] == 'enforce'
    disabled = load_policy(render(tmp_path, CONFIG.replace('<enforce>\n    <enabled>1</enabled>',
                                                           '<enforce>\n    <enabled>0</enabled>')))
    assert not [x for x in disabled['policies'] if x['uuid'] == VIRTUAL_UUID]


def test_enforce(tmp_path):
    state = tmp_path / 'state'
    status = compile_policy(render(tmp_path, CONFIG), str(state))[0]
    assert status['enforce']['active']
    assert status['enforce']['redirect_port'] == 53
    assert 'enforce' in status['changed']
    rules = json.loads((state / 'enforce.json').read_text())
    assert rules['interfaces'] == ['lan', 'opt1'] and rules['redirect_dns'] and rules['block_dot']
    assert rules['block_quic'] and not rules['redirect_self'] and rules['redirect_port'] == 53
    assert (state / 'enforce_exclude.txt').read_text().split() == ['10.10.0.1/32', '192.168.40.2/32']
    # canary domains answer NXDOMAIN (reject) for every client
    dns = json.loads((state / 'dns_policies.json').read_text())
    canary = [x for x in dns['policies'] if set(CANARY_DOMAINS) <= set(x.get('domains', []))]
    assert canary and canary[0]['rcode'] == 'NXDOMAIN' and canary[0]['source_nets'] == []
    assert status['policies'][VIRTUAL_UUID]['layers'] == ['dns']
    # unchanged: nothing to reload
    assert 'enforce' not in compile_policy(render(tmp_path, CONFIG), str(state))[0]['changed']


def test_strip_https_needs_dnsdist(tmp_path):
    status = compile_policy(render(tmp_path, CONFIG), str(tmp_path / 'state'))[0]
    assert status['enforce']['redirect_port'] == 53
    assert any('os-bergfried-dnsdist' in x for x in status['enforce']['warnings'])


def test_strip_https_with_dnsdist(tmp_path, monkeypatch):
    import lib.enforce
    marker = tmp_path / 'bergfried_dnsdist.inc'
    marker.write_text('')
    monkeypatch.setattr(lib.enforce, 'DNSDIST_PLUGIN', str(marker))
    state = tmp_path / 'state'
    status = compile_policy(render(tmp_path, CONFIG), str(state))[0]
    assert status['enforce']['redirect_port'] == 5357 and not status['enforce']['warnings']
    rules = json.loads((state / 'enforce.json').read_text())
    assert rules['redirect_port'] == 5357 and rules['redirect_self']
    # without "Redirect DNS" nothing reaches the filter
    xml = CONFIG.replace('<redirect_dns>1</redirect_dns>', '<redirect_dns>0</redirect_dns>')
    status = compile_policy(render(tmp_path, xml), str(tmp_path / 'state2'))[0]
    assert status['enforce']['redirect_port'] == 53
    assert any('Redirect DNS' in x for x in status['enforce']['warnings'])


def test_bergfried_disabled(tmp_path):
    xml = CONFIG.replace('<general><enabled>1</enabled></general>', '<general><enabled>0</enabled></general>')
    status = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'))[0]
    assert not status['enforce']['active']
    assert json.loads((tmp_path / 'state' / 'enforce.json').read_text())['interfaces'] == []


class_stub = r"""
<?php
class StubFw {
    public $tables = []; public $nat = []; public $filter = [];
    function registerTable($n, $p, $f) { $this->tables[] = $n; }
    function registerDestinationNatRule($prio, $rule) { $this->nat[] = $rule; }
    function getInterfaceMapping() { return []; }
    function registerFilterRule($prio, $rule, $opts, $label) { $this->filter[] = $rule; }
}

"""


def test_firewall_hook(tmp_path):
    """ run bergfried_enforce_firewall() with a stub of the OPNsense firewall plugin """
    state = tmp_path / 'state'
    compile_policy(render(tmp_path, CONFIG), str(state))
    rules = json.loads((state / 'enforce.json').read_text())
    rules['doh_ips'] = 2
    path = tmp_path / 'enforce.json'
    path.write_text(json.dumps(rules))
    source = open(FIREWALL_INC).read().replace('/var/db/bergfried/enforce.json', str(path))
    script = tmp_path / 'run.php'
    script.write_text(class_stub + source.replace('<?php', '', 1) + r"""
$fw = new StubFw();
bergfried_enforce_firewall($fw);
echo json_encode(['tables' => $fw->tables, 'nat' => $fw->nat, 'filter' => $fw->filter]);
""")
    out = json.loads(subprocess.run(['php', str(script)], capture_output=True, text=True, check=True).stdout)
    assert out['tables'] == ['bergfried_enf_excl', 'bergfried_enf_doh', 'bergfried_enf_inside']
    # DNS over HTTPS by address: to the rule that blocks, not to the web proxy
    direct = [x for x in out['nat'] if x.get('nordr')]
    assert [(x['interface'], x['to'], x['to_port']) for x in direct] == [(y, '<bergfried_enf_doh>', '443') for y in ('lan', 'opt1')]
    out['nat'] = [x for x in out['nat'] if not x.get('nordr')]
    # 2 interfaces x IPv4/IPv6
    assert len(out['nat']) == 4
    nat = out['nat'][0]
    assert nat['from'] == '<bergfried_enf_excl>' and nat['from_not'] is True
    assert nat['localport'] == '53' and nat['to'] == '(self)' and nat['to_not'] is True
    assert nat['to_port'] == '53' and nat['pass'] == 'pass'
    assert {x['target'] for x in out['nat']} == {'127.0.0.1', 'fd62:6572:6766::1'}
    # HTTPS record filter wanted, but dnsdist does not run here: plain redirect to Unbound
    rules['redirect_port'] = 5357
    rules['redirect_self'] = True
    path.write_text(json.dumps(rules))
    out2 = json.loads(subprocess.run(['php', str(script)], capture_output=True, text=True, check=True).stdout)
    assert out2['nat'][0]['localport'] == '53' and out2['nat'][0]['to'] == '(self)'
    # two other ports for DNS, DoT, DoH addresses, QUIC per interface
    assert len(out['filter']) == 10
    assert {x['to_port'] for x in out['filter']} == {'853', '443', '5353', '9953'}
    # discovery in the own networks goes on
    assert all(x['to'] == '<bergfried_enf_inside>' and x['to_not'] for x in out['filter'] if x['to_port'] in ('5353', '9953'))
    inside = (tmp_path / 'enforce_inside.txt').read_text().split()
    assert '224.0.0.0/4' in inside and '192.168.0.0/16' in inside and not [x for x in inside if x.endswith('/0')]
    assert all(x['type'] == 'reject' and x['from_not'] for x in out['filter'])
    assert any(x['to'] == '<bergfried_enf_doh>' for x in out['filter'])


def test_builtin_policies_counted_apart(tmp_path):
    """ the status line names DNS enforcement apart from the own policies """
    status = compile_policy(render(tmp_path, CONFIG), str(tmp_path / 'state'))[0]
    assert status['active'] == 0 and status['builtin'] == ['DNS enforcement']


def test_wan_warning(tmp_path):
    xml = CONFIG.replace('<interfaces>lan,opt1</interfaces><exclude>', '<interfaces>wan</interfaces><exclude>')
    status = compile_policy(render(tmp_path, xml), str(tmp_path / 'state'))[0]
    assert any('WAN selected' in x for x in status['enforce']['warnings'])
