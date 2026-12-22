"""
Intrusion prevention per security policy. With BERGFRIED_ET_ARCHIVE_TEST (the
real archive of Emerging Threats Open) and Suricata the complete result is
loaded, else a small archive in the same format.
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib import ips  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.events import Collector  # noqa: E402
from test_compiler import render  # noqa: E402

REAL = os.environ.get('BERGFRIED_ET_ARCHIVE_TEST', '')


def meta(severity='Major', target='Client_Endpoint', more=''):
    return 'metadata:attack_target %s, created_at 2024_01_01, signature_severity %s%s;' % (target, severity, more)


RULES = {
    'emerging-malware': [
        'alert dns $HOME_NET any -> any any (msg:"ET MALWARE Lookup"; dns.query; content:"evil.example"; nocase; '
        'classtype:domain-c2; sid:2000001; rev:3; %s)' % meta(),
        'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE Stage 2\\; checkin"; flow:established,to_server; '
        'flowbits:isset,ET.stage1; http.uri; content:"/gate.php"; classtype:command-and-control; sid:2000002; rev:1; %s)' % meta('Critical'),
        'alert tcp any any -> any any (msg:"ET MALWARE Anywhere"; flow:established; content:"|de ad be ef|"; '
        'classtype:trojan-activity; sid:2000003; rev:1;)',
        '#alert tcp any any -> any any (msg:"ET MALWARE Disabled"; content:"x"; classtype:trojan-activity; sid:2000004; rev:1;)',
        'alert http $HOME_NET any -> any any (msg:"ET MALWARE Unsure"; http.uri; content:"/unsure"; '
        'classtype:trojan-activity; sid:2000005; rev:1; %s)' % meta('Major', more=', confidence Low'),
    ],
    'emerging-hunting': [
        'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET HUNTING Stage 1"; flow:established,to_client; '
        'file.data; content:"stage1"; flowbits:set,ET.stage1; classtype:misc-activity; sid:2000010; rev:1;)',
        'alert http any any -> any any (msg:"ET HUNTING Noise"; http.uri; content:"/noise"; classtype:misc-activity; sid:2000011; rev:1;)'],
    'emerging-web_server': [
        'alert http $EXTERNAL_NET any -> [$HTTP_SERVERS,$HOME_NET] $HTTP_PORTS (msg:"ET WEB_SERVER Injection"; '
        'flow:established,to_server; http.uri; content:"union select"; nocase; classtype:web-application-attack; '
        'sid:2000020; rev:1; %s)' % meta('Minor', 'Server'),
        'alert smtp ![$SMTP_SERVERS,$DNS_SERVERS] any -> $HOME_NET any (msg:"ET WEB_SERVER Negated"; content:"x-test"; '
        'classtype:web-application-attack; sid:2000021; rev:1; %s)' % meta('Critical', 'Server')],
    'emerging-exploit': [
        'alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"ET EXPLOIT Server hole CVE-2017-0144"; flow:established,to_server; '
        'content:"|ff|SMB"; reference:cve,2017-0144; classtype:attempted-admin; sid:2000030; rev:1; %s)' % meta('Minor', 'SMB_Server'),
        'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Client hole"; flow:established,to_client; file.data; '
        'content:"exploit"; classtype:attempted-admin; sid:2000031; rev:1; %s)' % meta(more=', cve CVE_2024_1')],
    'emerging-info': ['alert http $HOME_NET any -> any any (msg:"ET INFO Hello"; http.uri; content:"/hello"; sid:2000040; rev:1;)'],
}
NAMES = {'clients': 'aaaaaaaa-0000-0000-0000-000000000001', 'servers': 'aaaaaaaa-0000-0000-0000-000000000002',
         'rest': 'aaaaaaaa-0000-0000-0000-000000000003'}
CONFIG = """
<opnsense>
<interfaces>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
  <opt1><if>vtnet2</if><ipaddr>192.168.50.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:5::1</ipaddrv6><subnetv6>64</subnetv6></opt1>
</interfaces>
<OPNsense>
<IDS><general><enabled>1</enabled><mode>netmap</mode><interfaces>lan,opt1</interfaces></general></IDS>
<Bergfried><general><enabled>1</enabled></general><security>
  <policy uuid="{clients}"><enabled>1</enabled><sequence>20</sequence><name>Employees</name><interfaces>lan</interfaces>
    <network>lan</network><ips>clients</ips><ips_mode>protect</ips_mode><ips_exclude>192.168.40.200</ips_exclude></policy>
  <policy uuid="{servers}"><enabled>1</enabled><sequence>10</sequence><name>Servers</name><interfaces>lan,opt1</interfaces>
    <network>opt1</network><ips>servers</ips><ips_mode>protect</ips_mode><ips_off>2000003</ips_off></policy>
  <policy uuid="{rest}"><enabled>1</enabled><sequence>30</sequence><name>Rest</name><interfaces>lan,opt1</interfaces>
    <network>any</network><ips>clients</ips><ips_mode>detect</ips_mode></policy>
</security></Bergfried></OPNsense></opnsense>
""".format(**NAMES)


def write_archive(path, rules):
    with tarfile.open(path, 'w:gz') as tar:
        for name, lines in rules.items():
            data = ('# comment\n' + '\n'.join(lines) + '\n').encode()
            info = tarfile.TarInfo('rules/%s.rules' % name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


@pytest.fixture
def env(tmp_path, monkeypatch):
    archive = tmp_path / 'et.tar.gz'
    write_archive(archive, RULES)
    monkeypatch.setenv('BERGFRIED_ET_ARCHIVE', str(archive))
    monkeypatch.setenv('BERGFRIED_IPS_RULES', str(tmp_path / 'bergfried-ips.rules'))

    def run(xml=CONFIG):
        filename = render(tmp_path, xml)
        policy = load_policy(filename)
        status, _ = compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver(policy['interfaces']))
        path = tmp_path / 'bergfried-ips.rules'
        rules = {}
        for line in path.read_text().splitlines() if path.exists() else []:
            if not line.startswith('#'):
                sid = int(re.search(r'sid:(\d+);', line).group(1))
                assert sid not in rules
                rules[sid] = line
        return policy, status, rules
    return run, tmp_path


def of(rules, net):
    """ {original sid: [lines]} of the copies for one network """
    result = {}
    for sid, line in rules.items():
        if net in line.split('(msg')[0]:
            result.setdefault(ips.original_sid(sid), []).append(line)
    return result


def test_profiles(env):
    run, _ = env
    policy, status, rules = run()
    clients, servers = of(rules, '192.168.40.0/25'), of(rules, '192.168.50.0/24')
    # employees: malware and client holes; no server rules, nothing about ordinary traffic
    assert set(clients) == {2000001, 2000002, 2000003, 2000005, 2000010, 2000031}
    assert clients[2000001][0].startswith('drop dns [192.168.40.0/25,') and '192.168.40.200' not in clients[2000001][0]
    assert clients[2000005][0].startswith('alert')          # low confidence only reports
    # "any -> any": one copy per direction
    heads = sorted(x.split(' (msg')[0] for x in clients[2000003])
    assert len(heads) == 2 and heads[0].endswith('-> any any') and heads[1].startswith('drop tcp any any -> [192')
    # the rule that sets the flowbit comes along, silently
    assert clients[2000010][0].startswith('alert') and 'flowbits:noalert;' in clients[2000010][0]
    # servers: rule 2000003 switched off, medium severity reports, IPv6 of the interface
    assert set(servers) == {2000001, 2000002, 2000005, 2000010, 2000020, 2000021, 2000030, 2000031}
    assert servers[2000020][0].startswith('alert http $EXTERNAL_NET any -> [[192.168.50.0/24,2001:db8:5::/64],[')
    assert servers[2000021][0].startswith('drop smtp ![$SMTP_SERVERS,$DNS_SERVERS] any -> [192.168.50.0/24,')
    state = status['ips'][NAMES['clients']]
    assert state['rules'] == 5 and state['blocking'] == 4 and state['warnings'] == []
    # the last policy only gets what is left of its interfaces: the excluded host belongs to the first one
    assert any('cover this network completely' in x for x in status['ips'][NAMES['rest']]['warnings'])


def test_patch_profile_and_detect(env):
    run, _ = env
    xml = CONFIG.replace('<ips>servers</ips>', '<ips>patch</ips>')
    _, _, rules = run(xml)
    servers = of(rules, '192.168.50.0/24')
    assert set(servers) == {2000030, 2000031} and all(x.startswith('drop') for y in servers.values() for x in y)
    _, status, rules = run(xml.replace('<ips_mode>protect</ips_mode>', '<ips_mode>detect</ips_mode>'))
    assert rules and all(x.startswith('alert') for x in rules.values())
    assert status['ips'][NAMES['clients']]['blocking'] == 0


def test_unchanged_and_switched_off(env):
    run, tmp_path = env
    assert run()[1]['sni_changed']
    assert not run()[1]['sni_changed']
    _, status, rules = run(re.sub('<ips>[a-z]+</ips>', '', CONFIG))
    assert status['sni_changed'] and status['ips'] == {} and not (tmp_path / 'bergfried-ips.rules').exists()


def test_archive_missing(env, monkeypatch):
    run, tmp_path = env
    monkeypatch.setenv('BERGFRIED_ET_ARCHIVE', str(tmp_path / 'none'))
    _, status, rules = run()
    assert rules == {} and any('not downloaded' in x for x in status['ips'][NAMES['clients']]['warnings'])


def test_event_names_the_policy(env):
    run, tmp_path = env
    policy, _, rules = run()
    sid = [x for x in rules if ips.original_sid(x) == 2000001 and '192.168.40.0/25' in rules[x]][0]
    eve = tmp_path / 'eve.json'
    eve.write_text(json.dumps({
        'timestamp': '2026-12-22T14:00:00.000000+0100', 'event_type': 'alert', 'src_ip': '192.168.40.7', 'dest_ip': '9.9.9.9',
        'dest_port': 53, 'proto': 'UDP',
        'alert': {'signature_id': sid, 'signature': 'ET MALWARE Lookup', 'action': 'blocked', 'severity': 1}}) + '\n')
    (tmp_path / 'state' / 'collect_state.json').write_text('{"initialized": true}')
    event = Collector(str(tmp_path / 'state'), policy, {}, eve_log=str(eve)).eve()[0]
    assert event['layer'] == 'ips' and event['policy'] == 'Employees' and event['detail'] == 'ET MALWARE Lookup (2000001)'


def test_header_with_spaces():
    assert ips.split_header('alert tcp [$HOME_NET, 10.0.0.0/8] any -> any [80, 443] (msg:"a (b)"; sid:1;)')[:7] == \
        ['alert', 'tcp', '[$HOME_NET, 10.0.0.0/8]', 'any', '->', 'any', '[80, 443]']
    assert ips.split_header('# just a comment with sid:1') is None


SURICATA = """%%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"
%s
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
default-rule-path: %s
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
rule-files:
  - bergfried-ips.rules
app-layer:
  protocols:
%s
"""


@pytest.mark.skipif(shutil.which('suricata') is None, reason='suricata not installed')
@pytest.mark.parametrize('real', [False] + ([True] if REAL else []))
def test_suricata_loads_everything(env, monkeypatch, real):
    run, tmp_path = env
    if real:
        monkeypatch.setenv('BERGFRIED_ET_ARCHIVE', REAL)
    _, status, rules = run(CONFIG.replace('<ips>servers</ips>', '<ips>dmz</ips>'))
    counts = {k: (v['rules'], v['blocking']) for k, v in status['ips'].items()}
    print('rules per policy (all, blocking):', counts, 'lines', len(rules))
    (tmp_path / 'suricata.yaml').write_text(SURICATA % (
        '\n'.join('    %s: "$HOME_NET"' % x for x in sorted(ips.HOME_VARS - {'HOME_NET'}) + ['AIM_SERVERS']), tmp_path,
        '\n'.join('    %s:\n      enabled: yes' % x for x in (
            'telnet', 'rfb', 'mqtt', 'krb5', 'snmp', 'ike', 'tls', 'dcerpc', 'ftp', 'rdp', 'ssh', 'http2', 'smtp', 'imap',
            'smb', 'nfs', 'tftp', 'dns', 'http', 'ntp', 'quic', 'dhcp', 'sip'))))
    result = subprocess.run(['suricata', '-T', '-v', '-c', str(tmp_path / 'suricata.yaml'), '-l', str(tmp_path)],
                            capture_output=True, text=True)
    output = result.stdout + result.stderr
    loaded = re.search(r'(\d+) rules successfully loaded, (\d+) rules failed', output)
    assert loaded, output[-3000:]
    errors = [x for x in output.splitlines() if x.startswith('E:') or 'error' in x.lower()][:12]
    print(loaded.group(0))
    if real:
        assert counts[NAMES['clients']][0] > 5000 and counts[NAMES['clients']][1] > 1000, counts
        # a handful of rules may be too new for the Suricata of the test machine
        assert int(loaded.group(2)) <= len(rules) * 0.01, errors
    else:
        assert loaded.group(1) == str(len(rules)) and loaded.group(2) == '0', output[-3000:]
