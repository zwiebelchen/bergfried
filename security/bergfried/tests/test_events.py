"""
Tests for threat protection (virtual policies), the event log, the
quarantine and the self test.
"""
import shutil
import subprocess
import json
import os
import time

import pytest

from test_compiler import render
from lib.compiler import compile_policy
from lib.config import load_policy
from lib.events import Collector, EventStore, label_map, parse_filterlog, to_syslog
from lib.quarantine import Quarantine
from lib.selftest import SelfTest
from lib.threat import UUID_IN, UUID_OUT, virtual_policies

NOW = 1766400000.0

CONFIG = """
<opnsense>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <threat><enabled>1</enabled><inbound_interfaces>wan</inbound_interfaces><outbound_interfaces>lan</outbound_interfaces>
    <lists>c2,drop,compromised,malware</lists></threat>
  <quarantine><enabled>1</enabled><interfaces>lan</interfaces><triggers>threat,ips,av</triggers><minutes>30</minutes>
    <exclude>192.168.40.10</exclude></quarantine>
  <logging><retention>7</retention><syslog>1</syslog><pass>0</pass></logging>
</Bergfried></OPNsense></opnsense>
"""


def test_threat_virtual_policies(tmp_path):
    policy = load_policy(render(tmp_path, CONFIG))
    virtual = {x['uuid']: x for x in policy['policies']}
    assert virtual[UUID_IN]['traffic'] == 'inbound' and virtual[UUID_IN]['interfaces'] == ['wan']
    assert virtual[UUID_IN]['selectors'] == ['threat:drop', 'threat:compromised', 'threat:c2']
    assert virtual[UUID_OUT]['selectors'] == ['threat:c2', 'threat:drop', 'threat:malware']
    assert virtual_policies(dict(policy['threat'], lists=['malware', 'malware-medium']))[-1]['selectors'] == ['threat:malware']
    assert virtual_policies(dict(policy['threat'], lists=['c2', 'malware-medium']))[-1]['selectors'] == ['threat:c2', 'threat:malware-medium']
    assert policy['quarantine']['minutes'] == 30 and policy['logging']['retention'] == 7
    # without os-bergfried-webfilter the policies say so instead of failing
    status = compile_policy(render(tmp_path, CONFIG), str(tmp_path / 'state'))[0]
    assert status['policies'][UUID_OUT]['warnings']


def test_parse_filterlog():
    line = ('<134>1 2026-12-22T01:00:00+01:00 fw filterlog 4711 - [meta sequenceId="5"] 96,,,bergfried_0123,vtnet1,'
            'match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,192.168.40.23,198.51.100.7,51515,443,0,S,1,,64240,,mss')
    assert parse_filterlog(line) == ('bergfried_0123', 'block', 'in', 'tcp', '192.168.40.23', '198.51.100.7', 443)
    assert parse_filterlog('Dec 22 01:00:00 fw filterlog[1]: 96,,,lbl,vtnet1,match,pass,out,6,0x00,0x00000,64,'
                           'icmp6,58,40,2001:db8::23,2001:db8:1::7') == (
        'lbl', 'pass', 'out', 'icmp6', '2001:db8::23', '2001:db8:1::7', None)
    assert parse_filterlog('Dec 22 01:00:00 fw kernel: something') is None


def write(path, lines, mode='a'):
    with open(path, mode) as handle:
        handle.write(''.join(x + '\n' for x in lines))


@pytest.fixture
def logs(tmp_path):
    state = tmp_path / 'state'
    state.mkdir()
    (state / 'pf_rules.json').write_text(json.dumps({'rules': [
        {'table': 'bergfried_aaaa', 'uuid': UUID_OUT}, {'table': 'bergfried_bbbb', 'uuid': 'p-1'}]}))
    paths = {name: tmp_path / name for name in ('filter.log', 'eve.json', 'cicap.log')}
    for path in paths.values():
        path.write_text('old line, before the first run\n')
    return tmp_path, state, paths


def collector(tmp_path, state, paths, policy, now=NOW):
    users = {'192.168.40.23': {'user': 'jdoe'}}
    return Collector(str(state), policy, label_map(str(state)), users=users, filter_log=str(paths['filter.log']),
                     eve_log=str(paths['eve.json']), cicap_log=str(paths['cicap.log']), now=now)


def test_collect(logs):
    tmp_path, state, paths = logs
    policy = load_policy(render(tmp_path, CONFIG))
    c = collector(tmp_path, state, paths, policy)
    assert c.collect() == []         # first run: start at the end
    c.save()
    write(paths['filter.log'], [
        'Dec 22 01:00:00 fw filterlog[1]: 96,,,bergfried_aaaa,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,'
        '192.168.40.23,198.51.100.7,51515,443,0,S',
        'Dec 22 01:00:01 fw filterlog[1]: 96,,,somebodyelse,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,'
        '192.168.40.24,198.51.100.8,51515,443,0,S',
        'Dec 22 01:00:02 fw filterlog[1]: 96,,,bergfried_bbbb,vtnet1,match,pass,in,4,0x0,,64,1,0,DF,17,udp,60,'
        '192.168.40.30,198.51.100.9,5000,53,40'])
    write(paths['eve.json'], [json.dumps({
        'timestamp': '2026-12-22T01:00:03.000000+0100', 'event_type': 'alert', 'src_ip': '192.168.40.40',
        'dest_ip': '198.51.100.10', 'dest_port': 443, 'proto': 'TCP',
        'alert': {'action': 'allowed', 'signature_id': 2027758, 'signature': 'ET MALWARE Cobalt Strike', 'severity': 1}}),
        json.dumps({'timestamp': '2026-12-22T01:00:04.000000+0100', 'event_type': 'alert', 'src_ip': '192.168.40.23',
                    'dest_ip': '198.51.100.11', 'proto': 'TCP', 'tls': {'sni': 'www.tiktok.com'},
                    'alert': {'action': 'blocked', 'signature_id': 3000000123, 'signature': 'Bergfried: No social media',
                              'severity': 3}}),
        json.dumps({'timestamp': '2026-12-22T01:00:04.000000+0100', 'event_type': 'alert', 'src_ip': '192.168.40.23',
                    'dest_ip': '198.51.100.11', 'proto': 'TCP', 'http': {'hostname': 'tiktok.com'},
                    'alert': {'action': 'blocked', 'signature_id': 3000000124, 'signature': 'Bergfried: No social media', 'severity': 3}}),
        json.dumps({'event_type': 'flow'})])
    write(paths['cicap.log'], ['Dec 22 01:00:05 fw c-icap[1]: VIRUS DETECTED: Eicar-Test-Signature , http client ip: '
                               '192.168.40.50, http user: -, http url: http://example.com/eicar.com'])
    write(str(state / 'dpi_events.jsonl'), [json.dumps({'time': NOW, 'table': 'bergfried_dpi_x', 'protocol': 'BitTorrent',
                                                         'src': '192.168.40.60', 'dst': '198.51.100.12'})], mode='w')
    c = collector(tmp_path, state, paths, policy)
    events = c.collect()
    c.save()
    by_layer = {}
    for e in events:
        by_layer.setdefault(e['layer'], []).append(e)
    pf = by_layer['pf']
    assert len(pf) == 1 and pf[0]['policy'] == 'Threat protection: botnet and malware'
    assert pf[0]['user'] == 'jdoe' and pf[0]['dport'] == 443
    assert by_layer['ips'][0]['severity'] == 1 and 'Cobalt Strike' in by_layer['ips'][0]['detail']
    assert by_layer['sni'][0]['dst'] == 'www.tiktok.com' and by_layer['sni'][0]['policy'] == 'No social media'
    assert by_layer['sni'][1]['dst'] == 'tiktok.com'
    assert by_layer['sni'][0]['action'] == 'block' and by_layer['sni'][0]['user'] == 'jdoe'
    assert by_layer['av'][0]['detail'] == 'Eicar-Test-Signature' and by_layer['av'][0]['user'] is None
    assert by_layer['dpi'][0]['detail'] == 'BitTorrent'
    assert 'layer=pf action=block policy="Threat protection: botnet and malware"' in to_syslog(pf[0])
    # a name somebody has chosen forges no second event
    assert to_syslog({'layer': 'dns', 'dst': 'a"\nlayer=av action=pass'}) == 'layer=dns dst="a\' layer=av action=pass"'
    # nothing new: nothing twice
    c = collector(tmp_path, state, paths, policy)
    assert c.collect() == []

    # with pass logging
    write(paths['filter.log'], ['Dec 22 01:00:06 fw filterlog[1]: 96,,,bergfried_bbbb,vtnet1,match,pass,in,4,0x0,,64,1,'
                                '0,DF,17,udp,60,192.168.40.30,198.51.100.9,5000,53,40'])
    c = collector(tmp_path, state, paths, policy)
    assert [e['action'] for e in c.collect(include_pass=True)] == ['pass']

    # rotation: a new, shorter file is read from the start
    paths['filter.log'].unlink()
    write(paths['filter.log'], ['Dec 22 02:00:00 fw filterlog[1]: 96,,,bergfried_aaaa,vtnet1,match,block,in,4,0x0,,64,1,'
                                '0,DF,6,tcp,60,192.168.40.23,198.51.100.7,51515,443,0,S'], mode='w')
    c.save()
    c = collector(tmp_path, state, paths, policy)
    assert len(c.collect()) == 1


def test_event_store(tmp_path):
    store = EventStore(str(tmp_path / 'events.db'))
    base = {f: None for f in ('policy_uuid', 'policy', 'user', 'dst', 'dport', 'proto', 'detail', 'severity')}
    store.add([dict(base, time=NOW - 10, layer='dns', action='block', src='192.168.40.23', user='jdoe',
                    dst='doubleclick.net', policy='Ad blocking'),
               dict(base, time=NOW - 5, layer='ips', action='alert', src='192.168.40.40', detail='ET MALWARE x (1)',
                    severity=1),
               dict(base, time=NOW - 10 * 86400, layer='pf', action='block', src='10.0.0.1')])
    total, rows = store.search(hours=24, now=NOW)
    assert total == 2 and rows[0]['layer'] == 'ips'
    assert store.search(hours=24, text='jdoe', now=NOW)[0] == 1
    assert store.search(hours=24, layer='dns', action='block', now=NOW)[0] == 1
    summary = store.summary(24, now=NOW)
    assert summary['top_users'] == [{'name': 'jdoe', 'count': 1}]
    assert summary['threats'] == [{'name': 'ET MALWARE x (1)', 'count': 1}]
    assert store.purge(7, now=NOW) == 1
    store.close()


def test_quarantine(tmp_path):
    settings = {'enabled': True, 'triggers': ['threat', 'ips'], 'minutes': 30, 'exclude': []}
    q = Quarantine(str(tmp_path), settings, local_networks=['192.168.40.0/24'],
                   exclude=['192.168.40.1/32', '192.168.40.10/32'], pfctl=None)
    events = [
        {'layer': 'pf', 'action': 'block', 'policy_uuid': UUID_OUT, 'src': '192.168.40.23', 'dst': '198.51.100.7',
         'user': 'jdoe'},
        {'layer': 'dns', 'action': 'block', 'policy': 'Threat protection: botnet and malware', 'src': '192.168.40.24',
         'dst': 'evil.example'},
        {'layer': 'ips', 'action': 'alert', 'severity': 2, 'src': '192.168.40.25', 'detail': 'minor'},
        {'layer': 'ips', 'action': 'alert', 'severity': 1, 'src': '192.168.40.10', 'detail': 'excluded host'},
        {'layer': 'ips', 'action': 'alert', 'severity': 1, 'src': '198.51.100.99', 'detail': 'not a client'},
        {'layer': 'av', 'action': 'block', 'src': '192.168.40.26', 'detail': 'trigger off'},
    ]
    result = q.process(events, now=NOW)
    assert [e['src'] for e in result] == ['192.168.40.23', '192.168.40.24']
    assert result[0]['action'] == 'quarantine' and result[0]['user'] == 'jdoe'
    assert (tmp_path / 'quarantine.txt').read_text().split() == ['192.168.40.23', '192.168.40.24']
    # repeated trigger extends, does not log again
    assert q.process(events[:1], now=NOW + 600) == []
    assert q.hosts['192.168.40.23']['until'] == NOW + 600 + 1800
    # release by hand and by time
    assert q.release('192.168.40.24', now=NOW + 700)['action'] == 'release'
    result = q.process([], now=NOW + 600 + 1801)
    assert [(e['action'], e['src']) for e in result] == [('release', '192.168.40.23')]
    assert (tmp_path / 'quarantine.txt').read_text() == ''


def test_selftest(tmp_path):
    state = tmp_path / 'state'
    xml = CONFIG.replace('<threat><enabled>1</enabled>', '<threat><enabled>0</enabled>')
    status = compile_policy(render(tmp_path, xml), str(state))[0]
    policy = load_policy(render(tmp_path, xml))
    (state / 'pf_rules.json').write_text(json.dumps({'rules': [{'table': 'bergfried_aaaa', 'uuid': 'x'}]}))
    (state / 'quarantine.json').write_text('{}')

    def runner(args):
        if args[-1] == '-sT':
            return 'bergfried_aaaa\nbergfried_quarantine\n'
        if args[-1] == '-sr':
            return 'block drop in quick on vtnet1 from any to <bergfried_aaaa> label "bergfried_aaaa"\n'
        if args[-1] == 'show':
            return '   198.51.100.0/24\n'
        return ''
    results = {r['name']: r for r in SelfTest(policy, str(state), runner=runner, crontab=str(tmp_path / 'none'),
                                              now=time.time()).run_all()}
    assert results['Policies compiled']['status'] in ('ok', 'warn')
    assert results['pf rules']['status'] == 'ok'
    assert results['Quarantine']['status'] == 'ok'
    assert results['Event log']['status'] == 'warn'

    def broken(args):
        return ''
    results = {r['name']: r for r in SelfTest(policy, str(state), runner=broken, crontab=str(tmp_path / 'none')).run_all()}
    assert results['pf rules']['status'] == 'fail' and 'bergfried_aaaa' in results['pf rules']['detail']
    assert results['Quarantine']['status'] == 'fail'


def test_selftest_sees_unused_redirection(tmp_path):
    rule = 'rdr pass on openvpn inet proto tcp from <bergfried_tls_src> to ! (self) port = https -> 127.0.0.1 port 3129\n' \
        '  [ Evaluations: 7         Packets: %d         Bytes: 0           States: 0     ]\n'
    other = 'rdr on vtnet1 inet proto udp from any to any port = domain -> 127.0.0.1\n  [ Evaluations: 7  Packets: 99  Bytes: 0  States: 0 ]\n'
    (tmp_path / 'tls_status.json').write_text(json.dumps({'enabled': True, 'active': True, 'sources': 1}))
    for output, status, text in ((other, 'fail', 'not loaded'), (rule % 0 + other, 'warn', 'redirect gateway'),
                                 (rule % 12 + other + rule % 3, 'ok', '15 packets')):
        test = SelfTest({'extensions': {}}, str(tmp_path), runner=lambda args: output if args[-1] == '-vsn' else '1')
        test.check_extensions()
        result = [x for x in test.results if x['name'] == 'TLS inspection'][0]
        assert result['status'] == status and text in result['detail'], result
    # after Apply the counter starts again, but pages came through a moment ago
    (tmp_path / 'stats').mkdir()
    (tmp_path / 'stats' / 'stats.json').write_text(json.dumps({'clients': {'10.10.12.2': {'last': 9000}}}))
    for now, status in ((9100, 'ok'), (20000, 'warn')):
        test = SelfTest({'extensions': {}}, str(tmp_path), runner=lambda args: rule % 0 if args[-1] == '-vsn' else '1', now=now)
        test.html_state = str(tmp_path)
        test.check_extensions()
        assert [x['status'] for x in test.results if x['name'] == 'TLS inspection'] == [status]


def test_collect_dns(logs):
    duckdb = pytest.importorskip('duckdb')
    tmp_path, state, paths = logs
    db_path = str(tmp_path / 'unbound.duckdb')
    con = duckdb.connect(db_path)
    con.execute('CREATE TABLE query (time BIGINT, client VARCHAR, domain VARCHAR, action INTEGER, blocklist VARCHAR)')
    con.execute("INSERT INTO query VALUES (?, '192.168.40.23', 'doubleclick.net.', 1, 'Bergfried: Ad blocking (ads:multi)'),"
                "(?, '192.168.40.24', 'example.com', 0, NULL), (?, '192.168.40.25', 'ads.example', 1, 'OISD'),"
                "(?, '192.168.40.23', 'old.example', 1, 'Bergfried: Ad blocking (ads:multi)')",
                [int(NOW) - 10, int(NOW) - 9, int(NOW) - 8, int(NOW) - 3600])
    con.close()
    policy = load_policy(render(tmp_path, CONFIG))
    c = collector(tmp_path, state, paths, policy)
    events = c.dns(db_path)
    assert [(e['dst'], e['policy'], e['user']) for e in events] == [('doubleclick.net', 'Ad blocking', 'jdoe')]
    assert c.dns(db_path) == []


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or not os.access('/var/db', os.W_OK), reason='PHP or OPNSENSE_CORE missing')
def test_blocks_come_before_the_web_proxy(tmp_path):
    """ quarantine and policies with addresses: pf translates before it filters, web traffic to the proxy would go past them """
    os.makedirs('/var/db/bergfried', exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))
    rule = {'type': 'block', 'interface': 'lan', 'ipprotocol': 'inet', 'direction': 'in', 'quick': True, 'from': 'lan', 'to': '<bergfried_aa>', 'descr': 'x'}
    items = [{'table': 'bergfried_aa', 'file': str(tmp_path / 'aa.txt'), 'pf_file': str(tmp_path / 'aa.pf'), 'rule': rule},
             {'table': 'bergfried_bb', 'file': str(tmp_path / 'bb.txt'), 'pf_file': str(tmp_path / 'bb.pf'), 'rule': dict(rule, type='pass', to='<bergfried_bb>')},
             {'table': 'bergfried_cc', 'file': str(tmp_path / 'cc.txt'), 'pf_file': str(tmp_path / 'cc.pf'), 'rule': dict(rule, to='', **{'from': '<bergfried_cc>'})}]
    (tmp_path / 'rules.json').write_text(json.dumps({'priority': 150000, 'protect_local': False, 'exclude_file': str(tmp_path / 'x'), 'rules': items}))
    plugin = open(os.path.join(here, '..', 'src/etc/inc/plugins.inc.d/bergfried.inc')).read().replace('/var/db/bergfried/pf_rules.json', str(tmp_path / 'rules.json'))
    (tmp_path / 'bergfried.inc').write_text(plugin)
    (tmp_path / 'config.xml').write_text('<opnsense><OPNsense><Bergfried><general><enabled>1</enabled></general><quarantine><enabled>1</enabled><interfaces>lan</interfaces></quarantine></Bergfried></OPNsense></opnsense>')
    done = subprocess.run(['php', os.path.join(here, 'rules_harness.php'), os.environ['OPNSENSE_CORE'], str(tmp_path / 'bergfried.inc'), 'bergfried_firewall', str(tmp_path / 'config.xml')],
                          capture_output=True, text=True)
    direct = [x.strip() for x in done.stdout.splitlines() if 'no rdr' in x]
    assert not done.stderr and len([x for x in direct if '<bergfried_quarantine>' in x]) == 4, done.stdout + done.stderr
    assert [x.split(' # ')[0] for x in direct if 'quarantine' not in x] == [
        '230 no rdr on vtnet1 inet proto tcp from {(vtnet1:network)} to {<bergfried_aa>} port {%s}' % x for x in ('80', '443')]
