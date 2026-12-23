"""
Intrusion prevention per security policy. With BERGFRIED_ET_ARCHIVE_TEST (the
real archive of Emerging Threats Open) and Suricata the complete result is
loaded, else a small archive in the same format.
"""
import io
import ipaddress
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
    assert servers[2000020][0].startswith('alert http ![$HOME_NET,2001:db8:5::/64] any -> [[192.168.50.0/24,2001:db8:5::/64],[')
    assert servers[2000021][0].startswith('drop smtp ![$SMTP_SERVERS,$DNS_SERVERS,2001:db8:5::/64] any -> [192.168.50.0/24,')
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


USERS = 'aaaaaaaa-0000-0000-0000-000000000009'
USER_POLICY = """<policy uuid="%s"><enabled>1</enabled><sequence>5</sequence><name>Developers</name><interfaces>lan</interfaces>
    <network>lan</network><users>group:dev</users><ips>patch</ips><ips_mode>detect</ips_mode>
    <ips_exclude>192.168.40.99</ips_exclude></policy></security>""" % USERS


class Logons:
    prefixes = ('user', 'group')
    addresses = set()

    def resolve(self, entries):
        return set(self.addresses), []


@pytest.fixture
def logons(env, monkeypatch):
    from lib import compiler
    run, tmp_path = env
    source = Logons()
    monkeypatch.setattr(compiler, 'load_sources', lambda _: {'user': source, 'group': source})
    monkeypatch.setenv('BERGFRIED_SURICATA_CONF', str(tmp_path / 'conf.d' / 'bergfried.yaml'))
    pushed = []
    monkeypatch.setattr(ips, 'push', lambda changes, path=None: pushed.append(changes) or True)

    def go(addresses, xml=CONFIG.replace('</security>', USER_POLICY)):
        Logons.addresses = set(addresses)
        return run(xml)
    return go, tmp_path, pushed


def plain(address):
    """ the IPv4 address in the first four bytes, see ips.stored() """
    return str(ipaddress.IPv4Address(ipaddress.IPv6Address(address).packed[:4]))


def members(tmp_path):
    return {x.name: [plain(y) for y in x.read_text().split()] for x in tmp_path.glob('ips-*.lst')}


def test_users(logons, monkeypatch):
    go, tmp_path, pushed = logons
    policy, status, rules = go(['192.168.40.7', '192.168.40.99', '10.9.9.9'])
    assert status['sni_changed'] and status['ips'][USERS]['rules'] == 2 and status['ips'][USERS]['warnings'] == []
    own = [x for x in rules.values() if 'dataset:isset' in x]
    other = [x for x in rules.values() if 'dataset:isnotset,bfips_taken,' in x]
    assert {ips.original_sid(k) for k, v in rules.items() if v in own} == {2000030, 2000031}
    # the client is the destination of these, and the source of the lookup of evil.example
    assert all('ip.dst; dataset:isset' in x for x in own)
    assert any('evil.example' in x and 'ip.src; dataset:isnotset' in x for x in other)
    # only policies behind the one for users have to skip them
    assert len(own) + len(other) == len(rules)
    sets = members(tmp_path)
    assert sets['ips-taken.lst'] == ['192.168.40.7', '192.168.40.99']       # 10.9.9.9 is not in the network
    assert [v for k, v in sets.items() if k != 'ips-taken.lst'] == [['192.168.40.7']]   # .99 is not inspected
    assert 'unix-command' in (tmp_path / 'conf.d' / 'bergfried.yaml').read_text()
    # an event carries the name of the policy whose copy matched
    sid = [k for k, v in rules.items() if v in own][0]
    assert Collector(str(tmp_path / 'state'), policy, {}).ips_policy(sid) == 'Developers'

    # logon and logoff: no reload, only the sets change
    pushed.clear()
    _, status, after = go(['192.168.40.8'])
    assert not status['sni_changed'] and after == rules
    name = [k for k in sets if k != 'ips-taken.lst'][0][4:-4]
    assert {(x, y, plain(z)) for x, y, z in pushed[0]} == {('dataset-add', 'taken', '192.168.40.8'), ('dataset-add', name, '192.168.40.8'),
                              ('dataset-remove', 'taken', '192.168.40.7'), ('dataset-remove', 'taken', '192.168.40.99'),
                              ('dataset-remove', name, '192.168.40.7')}
    # Suricata does not answer: reload
    monkeypatch.setattr(ips, 'push', lambda changes, path=None: False)
    _, status, _ = go(['192.168.40.9'])
    assert status['sni_changed'] and any('restart Suricata once' in x for x in status['ips'][USERS]['warnings'])
    # without the policy the rules are as before and the sets are gone
    _, _, rules = go([], CONFIG)
    assert rules and not any('dataset' in x for x in rules.values()) and members(tmp_path) == {}


def test_users_need_the_plugin(env, monkeypatch):
    run, tmp_path = env
    monkeypatch.setenv('BERGFRIED_SURICATA_CONF', str(tmp_path / 'conf.d' / 'bergfried.yaml'))
    _, status, _ = run(CONFIG.replace('</security>', USER_POLICY))
    assert any('os-bergfried-identity' in x for x in status['ips'][USERS]['warnings'])


def test_both_directions():
    rule = ips.Rule('alert tcp $HOME_NET 5 <> $EXTERNAL_NET 6 (msg:"x"; content:"x"; sid:7;)', 'malware')
    lines = ips.render(rule, 0, '[10.0.0.0/8]', 'alert', members='m', sets_dir='/x')
    assert [x.split(' (')[0] for x in lines] == ['alert tcp [10.0.0.0/8] 5 -> $EXTERNAL_NET 6',
                                                'alert tcp $EXTERNAL_NET 6 -> [10.0.0.0/8] 5']
    assert 'ip.src; dataset:isset,bfips_m,type ip,load /x/ips-m.lst' in lines[0] and 'ip.dst;' in lines[1]
    assert len(ips.render(rule, 0, '[10.0.0.0/8]', 'alert')) == 1


@pytest.mark.skipif(shutil.which('suricata') is None, reason='suricata not installed')
def test_decoded_text(tmp_path):
    """ base64_data has to stay the last buffer of a rule """
    rule = ips.Rule('alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"a\\; b"; flow:established; content:"x="; '
                    'base64_decode:bytes 20, offset 0, relative; base64_data; content:"evil"; sid:7;)', 'malware')
    ips.write_sets({'m': ['10.0.0.1']}, str(tmp_path))
    lines = ips.render(rule, 0, '[10.0.0.0/8]', 'alert', members='m', sets_dir=str(tmp_path))
    (tmp_path / 'r').write_text('\n'.join(lines) + '\n')
    (tmp_path / 'suricata.yaml').write_text(SURICATA % ('', tmp_path, '    http:\n      enabled: yes'))
    result = subprocess.run(['suricata', '-T', '-v', '-S', str(tmp_path / 'r'), '-c', str(tmp_path / 'suricata.yaml'), '-l', str(tmp_path)],
                            capture_output=True, text=True)
    assert '1 rules successfully loaded, 0 rules failed' in result.stdout + result.stderr, result.stdout + result.stderr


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
@pytest.mark.parametrize('users', [False, True])
def test_suricata_loads_everything(env, logons, monkeypatch, real, users):
    run, tmp_path = env
    go = logons[0]
    if real:
        monkeypatch.setenv('BERGFRIED_ET_ARCHIVE', REAL)
    xml = CONFIG.replace('<ips>servers</ips>', '<ips>dmz</ips>')
    if users:
        # everything twice: for the users, and for all others
        _, status, rules = go(['192.168.40.7'], xml.replace('</security>', USER_POLICY.replace('<ips>patch', '<ips>dmz')))
    else:
        _, status, rules = run(xml)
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
    print(loaded.group(0), sorted(set(re.sub(r'\d{4,}', '#', x)[:200] for x in errors))[:6])
    if real:
        assert counts[NAMES['clients']][0] > 5000 and counts[NAMES['clients']][1] > 1000, counts
        # a handful of rules may be too new for the Suricata of the test machine
        assert int(loaded.group(2)) <= len(rules) * 0.01, errors
    else:
        assert loaded.group(1) == str(len(rules)) and loaded.group(2) == '0', output[-3000:]


def write_pcap(path, client, server='9.9.9.9'):
    """ a client asks a web server and gets a harmful answer """
    from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap
    IP = IPv6 if ':' in client else IP  # noqa: N806
    request = b'GET /x HTTP/1.1\r\nHost: h.example\r\n\r\n'
    answer = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\nxx exploit yy'
    a, b = 101 + len(request), 501 + len(answer)
    packets = []
    for up, flags, seq, ack, data in (
            (1, 'S', 100, 0, b''), (0, 'SA', 500, 101, b''), (1, 'A', 101, 501, b''), (1, 'PA', 101, 501, request),
            (0, 'A', 501, a, b''), (0, 'PA', 501, a, answer), (1, 'A', a, b, b''), (1, 'FA', a, b, b''),
            (0, 'FA', b, a + 1, b''), (1, 'A', a + 1, b + 1, b'')):
        packet = Ether() / (IP(src=client, dst=server) / TCP(sport=40000, dport=80, flags=flags, seq=seq, ack=ack) if up
                            else IP(src=server, dst=client) / TCP(sport=80, dport=40000, flags=flags, seq=seq, ack=ack))
        packet = packet / Raw(data) if data else packet
        packet.time = 1000 + len(packets) / 100
        packets.append(packet)
    wrpcap(str(path), packets)


@pytest.mark.skipif(shutil.which('suricata') is None, reason='suricata not installed')
@pytest.mark.parametrize('client,policy', [('192.168.40.7', 'Developers'), ('192.168.40.8', 'Employees'), ('192.168.40.99', None)])
def test_suricata_picks_the_policy_of_the_user(logons, client, policy):
    """ real traffic: the user gets the profile of his group, the neighbour the one of the network """
    pytest.importorskip('scapy.all')
    go, tmp_path, _ = logons
    loaded, _, _ = go(['192.168.40.7', '192.168.40.99'])
    write_pcap(tmp_path / 't.pcap', client)
    (tmp_path / 'suricata.yaml').write_text(SURICATA % (
        '\n'.join('    %s: "$HOME_NET"' % x for x in sorted(ips.HOME_VARS - {'HOME_NET'})), tmp_path,
        '    http:\n      enabled: yes\n      libhtp:\n        default-config:\n          personality: IDS\n'
        '          request-body-limit: 100kb\n          response-body-limit: 100kb') +
        'outputs:\n  - eve-log:\n      enabled: yes\n      filename: eve.json\n      types:\n        - alert\n')
    result = subprocess.run(['suricata', '-c', str(tmp_path / 'suricata.yaml'), '-r', str(tmp_path / 't.pcap'), '-k', 'none',
                             '-l', str(tmp_path)], capture_output=True, text=True)
    (tmp_path / 'state' / 'collect_state.json').write_text('{"initialized": true}')
    events = Collector(str(tmp_path / 'state'), loaded, {}, eve_log=str(tmp_path / 'eve.json')).eve()
    assert [(x['policy'], x['detail']) for x in events] == (
        [(policy, 'ET EXPLOIT Client hole (2000031)')] if policy else []), result.stdout + result.stderr


@pytest.mark.skipif(shutil.which('suricata') is None, reason='suricata not installed')
def test_logons_reach_the_running_suricata(tmp_path):
    """ the command socket of a real Suricata takes the changes """
    import time
    (tmp_path / 'in').mkdir()
    ips.write_sets({'x': ['192.168.40.7']}, str(tmp_path))
    rule = ips.Rule('alert tcp $HOME_NET any -> any any (msg:"x"; content:"x"; sid:7;)', 'malware')
    (tmp_path / 'bergfried-ips.rules').write_text(ips.render(rule, 0, '[10.0.0.0/8]', 'alert', members='x', sets_dir=str(tmp_path))[0] + '\n')
    path = str(tmp_path / 's')
    (tmp_path / 'suricata.yaml').write_text(SURICATA % ('', tmp_path, '    http:\n      enabled: yes') +
                                            'unix-command:\n  enabled: yes\n  filename: %s\n' % path)
    process = subprocess.Popen(['suricata', '-c', str(tmp_path / 'suricata.yaml'), '-r', str(tmp_path / 'in'),
                                '--pcap-file-continuous', '-l', str(tmp_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if ips.push([], path):
                break
            time.sleep(0.2)
        changes = ips.write_sets({'x': ['192.168.40.8', '2001:db8::1']}, str(tmp_path))
        assert ips.push(changes, path)
        assert ips.push(changes, path)          # twice does no harm
        assert ips.push([('dataset-lookup', 'x', ips.stored('192.168.40.8'))], path)
        assert not ips.push([('dataset-add', 'unknown', ips.stored('192.168.40.8'))], path)
    finally:
        process.kill()
        process.wait()
    assert not ips.push([('dataset-add', 'x', ips.stored('192.168.40.8'))], path)


def test_outside():
    home = '[192.168.1.0/24,2001:db8:1::/64]'
    assert ips.outside('$EXTERNAL_NET', home) == '![$HOME_NET,2001:db8:1::/64]'
    assert ips.outside('![$SMTP_SERVERS, $DNS_SERVERS]', home) == '![$SMTP_SERVERS, $DNS_SERVERS,2001:db8:1::/64]'
    assert ips.outside('!$HOME_NET', home) == '![$HOME_NET,2001:db8:1::/64]'
    for token in ('any', home, '[1.2.3.4,$EXTERNAL_NET]', '!$EXTERNAL_NET', '![1.2.3.4]'):
        assert ips.outside(token, home) == token
    assert ips.outside('$EXTERNAL_NET', '[192.168.1.0/24]') == '$EXTERNAL_NET'


@pytest.mark.skipif(shutil.which('suricata') is None, reason='suricata not installed')
@pytest.mark.parametrize('client,server,found', [('192.168.1.5', '9.9.9.9', 1), ('2001:db8:1::5', '2620:fe::fe', 1), ('2001:db8:1::5', '2001:db8:1::80', 0), ('2001:db8:2::5', '2620:fe::fe', 0)])
def test_suricata_and_ipv6(tmp_path, client, server, found):
    """ HOME_NET of OPNsense holds IPv4 only, the rules have to work with IPv6 all the same """
    pytest.importorskip('scapy.all')
    write_pcap(tmp_path / 't.pcap', client, server)
    rule = ips.Rule('alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"x"; flow:established,to_client; file.data; content:"exploit"; sid:1; rev:1;)', 'emerging-x')
    (tmp_path / 'bergfried-ips.rules').write_text('\n'.join(ips.render(rule, 0, '[192.168.1.0/24,2001:db8:1::/64]', 'alert')) + '\n')
    (tmp_path / 'suricata.yaml').write_text(SURICATA % ('', tmp_path, '    http:\n      enabled: yes') + 'outputs:\n  - fast:\n      enabled: yes\n      filename: fast.log\n')
    done = subprocess.run(['suricata', '-c', str(tmp_path / 'suricata.yaml'), '-r', str(tmp_path / 't.pcap'), '-k', 'none', '-l', str(tmp_path)], capture_output=True, text=True)
    assert len((tmp_path / 'fast.log').read_text().splitlines()) == found, done.stdout + done.stderr
