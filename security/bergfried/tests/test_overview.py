""" Overview: which protection applies to which network and device """
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.overview import Overview, in_table  # noqa: E402
from test_compiler import render  # noqa: E402
import ipaddress  # noqa: E402

CONFIG = """
<opnsense>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>206.168.212.114</ipaddr><subnet>24</subnet></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
  <openvpn><if>openvpn</if></openvpn>
</interfaces>
<OPNsense>
  <OpenVPN><Instances><Instance><enabled>1</enabled><role>server</role><server>10.10.12.0/24</server></Instance></Instances></OpenVPN>
  <IDS><general><enabled>1</enabled><mode>netmap</mode><interfaces>lan</interfaces></general></IDS>
  <BergfriedTls><enabled>1</enabled></BergfriedTls>
  <BergfriedHtmlFilter><enabled>1</enabled><ips>1</ips></BergfriedHtmlFilter>
  <Bergfried>
    <general><enabled>1</enabled></general>
    <threat><enabled>1</enabled><outbound_interfaces>openvpn</outbound_interfaces></threat>
    <policies>
      <policy uuid="a"><enabled>1</enabled><sequence>900</sequence><action>block</action><traffic>outbound</traffic><interfaces>openvpn</interfaces>
        <network>any</network><selectors>app:tiktok,app:x</selectors></policy>
      <policy uuid="b"><enabled>1</enabled><sequence>1000</sequence><action>block</action><traffic>outbound</traffic><interfaces>lan</interfaces>
        <network>192.168.40.0/24</network><selectors>ads:multi</selectors><origin>adblock</origin></policy>
    </policies>
    <security><policy uuid="c"><enabled>1</enabled><sequence>50</sequence><name>Test</name><interfaces>openvpn,lan</interfaces><network>any</network>
      <ips>clients</ips><ips_mode>detect</ips_mode></policy></security>
  </Bergfried>
</OPNsense>
</opnsense>
"""


def overview(tmp_path, xml=CONFIG, stats=None, tls=None):
    policy = load_policy(render(tmp_path, xml))
    (tmp_path / 'inspection').mkdir(exist_ok=True)
    (tmp_path / 'inspection' / 'state.json').write_text('{"rules": 12576}')
    (tmp_path / 'tls_status.json').write_text(json.dumps(tls or {'active': True, 'enabled': True, 'malware_scan': False}))
    (tmp_path / 'tls_src.txt').write_text('10.10.12.0/24\n!10.10.12.9\n')
    (tmp_path / 'stats.json').write_text(json.dumps(stats or {
        'updated': 990, 'started': 500, 'hide_rules': 60176, 'block_rules': 71652,
        'clients': {'10.10.12.2': {'pages': 33, 'blocked': 51, 'denied': 0, 'requests': 900, 'last': 980},
                    '10.10.12.9': {'last': 970}, 'nonsense': {}}}))
    resolver = NetworkResolver(policy['interfaces'], ifconfig='/nonexistent', pfctl='/nonexistent')
    return Overview(policy, resolver, str(tmp_path), {'10.10.12.2': {'user': 'lars'}}, str(tmp_path / 'stats.json'), now=1000,
                    members=str(tmp_path / 'members.json')).build()


def states(item):
    return {k: v[0] for k, v in item['protection'].items()}


def test_networks_and_devices(tmp_path):
    data = overview(tmp_path)
    assert [(x['interface'], x['network']) for x in data['networks']] == [('lan', '192.168.40.0/24'), ('openvpn', '10.10.12.0/24')]
    lan, vpn = data['networks']
    assert states(vpn) == {'ads': 'off', 'apps': 'partial', 'threat': 'on', 'dns': 'off', 'decrypt': 'on', 'html': 'on', 'malware': 'off',
                           'attacks': 'report', 'dlp': 'off', 'search': 'off'}
    assert vpn['protection']['apps'][1].startswith('2 blocked, only for devices') and vpn['protection']['attacks'][1] == 'clients, only reports (decrypted traffic)'
    assert states(lan)['ads'] == 'partial' and states(lan)['html'] == 'off' and lan['protection']['attacks'][1] == 'clients, only reports (network)'
    assert lan['protection']['html'][1] == 'needs decryption'
    phone, exempt = data['devices']
    assert (phone['address'], phone['user'], phone['interface'], phone['pages'], phone['blocked']) == ('10.10.12.2', 'lars', 'openvpn', 33, 51)
    assert states(phone)['html'] == 'on' and states(exempt)['decrypt'] == states(exempt)['html'] == 'off'


def test_what_does_not_work(tmp_path):
    vpn = overview(tmp_path, stats={'updated': 990, 'hide_rules': 0, 'block_rules': 0})['networks'][1]['protection']
    assert vpn['html'] == ['broken', 'no rules loaded']
    vpn = overview(tmp_path, stats={'updated': 100, 'hide_rules': 5})['networks'][1]['protection']
    assert vpn['html'] == ['broken', 'the service does not run'] and vpn['attacks'][0] == 'broken'
    vpn = overview(tmp_path, tls={'active': False, 'enabled': True, 'problems': ['the web proxy is disabled']})['networks'][1]['protection']
    assert vpn['decrypt'] == ['broken', 'the web proxy is disabled'] and vpn['html'] == ['off', 'needs decryption']


def test_html_filter_for_some(tmp_path):
    def html(extra):
        data = overview(tmp_path, CONFIG.replace('<ips>1</ips></Berg', '<ips>1</ips>%s</Berg' % extra))
        return data['networks'][1]['protection']['html'], data['devices'][0]['protection']['html']
    other = ['off', 'not chosen on the page HTML filter']
    assert html('<clients>10.10.12.2,192.168.40.0/24</clients>') == (other, ['on', ''])
    assert html('<clients_exempt>10.10.12.2</clients_exempt>') == (['on', ''], ['exempt', 'exception on the page HTML filter'])
    assert html('<answers>1</answers><answer_clients>10.10.12.2</answer_clients>') == (['on', ''], ['on', 'answers cookie questions'])


def test_longest_prefix():
    lines = ['10.0.0.0/8', '!10.1.0.0/16', '10.1.2.0/24', '']
    for address, expected in (('10.2.0.1', True), ('10.1.0.1', False), ('10.1.2.3', True), ('192.168.0.1', False), ('::1', False)):
        assert in_table(ipaddress.ip_address(address), lines) == expected


def test_failures_seen_by_the_watchdog(tmp_path):
    names = {'decrypt': 'TLS inspection', 'attacks': 'Intrusion prevention in decrypted traffic'}
    for key, name in names.items():
        (tmp_path / 'health.json').write_text(json.dumps({'updated': 990, 'checks': {name: {'failed': True, 'detail': 'broken', 'since': 900}}}))
        data = overview(tmp_path, tls={'active': True, 'enabled': True, 'fail_open': ['attacks']})
        assert data['networks'][1]['protection'][key] == ['broken', 'broken']
        assert data['checks'] == [{'name': name, 'failed': True, 'detail': 'broken', 'since': 900, 'passes': key == 'attacks'}]


def cell(tmp_path, key, *changes, network=1, tls=None, device=None):
    xml = CONFIG
    for old, new in changes:
        assert old in xml, old
        xml = xml.replace(old, new)
    data = overview(tmp_path, xml, tls=tls)
    return (data['networks'][network] if device is None else data['devices'][device])['protection'][key]


ENFORCE = '<threat>', '<enforce><enabled>1</enabled><interfaces>lan,openvpn</interfaces><block_doh>doh</block_doh></enforce><threat>'
PROTECT = '<ips_mode>detect', '<ips_mode>protect'


def test_nothing_promises_too_much(tmp_path):
    """ "on" only where nothing passes without a decision """
    # DNS only counts for everybody when it is enforced
    assert cell(tmp_path, 'ads', network=0)[0] == 'partial' and cell(tmp_path, 'ads', ENFORCE, network=0)[0] == 'on'
    assert cell(tmp_path, 'apps', ENFORCE)[0] == 'on'
    assert cell(tmp_path, 'dns', ENFORCE)[0] == 'on'
    assert 'encrypted DNS' in cell(tmp_path, 'dns', ENFORCE, ('<block_doh>doh', '<block_doh>none'))[1]
    # or by the name in the connection
    sni = '<general><enabled>1</enabled></general>', '<general><enabled>1</enabled><sni_layer>1</sni_layer></general>'
    apps = '<interfaces>openvpn</interfaces>\n        <network>any</network>', '<interfaces>lan</interfaces>\n        <network>any</network>'
    assert cell(tmp_path, 'apps', sni, apps, network=0)[0] == 'on' and cell(tmp_path, 'apps', apps, network=0)[0] == 'partial'
    assert cell(tmp_path, 'apps', sni, apps, ('<mode>netmap', '<mode>pcap'), network=0)[0] == 'partial'
    # protocols are only known after some packets
    assert 'first packets' in cell(tmp_path, 'apps', ENFORCE, ('app:tiktok', 'dpi:ssh'))[1]
    # intrusion prevention
    assert cell(tmp_path, 'attacks', PROTECT) == ['partial', 'clients, blocks (decrypted traffic): only web traffic']
    assert cell(tmp_path, 'attacks', PROTECT, network=0) == ['partial', 'clients, blocks (network): not inside of encrypted connections']
    assert cell(tmp_path, 'attacks', PROTECT, ('<mode>netmap', '<mode>pcap'), network=0)[0] == 'report'
    assert cell(tmp_path, 'attacks', PROTECT, ('</ips_mode>', '</ips_mode><users>group:Staff</users>'))[1].endswith('only for some users, only web traffic')
    # decryption
    assert cell(tmp_path, 'decrypt', ('<BergfriedTls><enabled>1', '<BergfriedTls><block_quic>0</block_quic><enabled>1'))[0] == 'partial'


def test_exceptions(tmp_path):
    tls = '<BergfriedTls><enabled>1', '<BergfriedTls><exclude_sources>10.10.12.9</exclude_sources><enabled>1'
    assert cell(tmp_path, 'decrypt', tls, device=1)[0] == 'exempt' and cell(tmp_path, 'decrypt', device=1)[0] == 'off'
    assert cell(tmp_path, 'attacks', ('</ips_mode>', '</ips_mode><ips_exclude>10.10.12.2</ips_exclude>'), device=0)[0] == 'exempt'
    assert cell(tmp_path, 'dns', (ENFORCE[0], ENFORCE[1].replace('<block_doh>', '<exclude>10.10.12.2</exclude><block_doh>')), device=0)[0] == 'exempt'


def test_data_loss_prevention(tmp_path):
    def rules(*items, **more):
        text = '<BergfriedDlp><enabled>1</enabled><rules>%s</rules></BergfriedDlp><BergfriedTls>' % ''.join(
            '<rule uuid="r%d"><enabled>1</enabled><name>R</name>%s</rule>' % (i, x) for i, x in enumerate(items))
        return cell(tmp_path, 'dlp', ('<BergfriedTls>', text), device=0, **more)
    open_, closed = ({'active': True, 'enabled': True, 'fail_open': x} for x in (['data'], []))
    (tmp_path / 'members.json').write_text('{"r0": {"users": ["10.10.12.2/32"], "users_exempt": []}, "r1": {"users": [], "users_exempt": ["10.10.12.2/32"]}}')
    assert rules('') == ['report', '1 rules, uploads to web sites']
    assert rules('<action>block</action>', tls=closed)[0] == 'on' and rules('<action>block</action>', tls=open_)[0] == 'partial'
    assert rules('<action>block</action><users>group:A</users>', tls=closed)[0] == 'on'
    assert rules('<clients>192.168.40.0/24</clients>') == ['off', 'no rule for this device']
    assert rules('<clients>192.168.40.0/24</clients>', '<users_exempt>group:B</users_exempt>') == ['exempt', 'exception in the rules']


def test_users_of_the_html_filter(tmp_path):
    """ chosen by name: where they are at the moment, nobody there means nobody """
    def chosen(field, text='user:lars,192.168.1.0/24', answers='', who='["10.10.12.2/32"]'):
        (tmp_path / 'members.json').write_text('{"html:%s": {"users": %s}}' % (field, who))
        return cell(tmp_path, 'html', ('<BergfriedHtmlFilter>', '<BergfriedHtmlFilter>%s<%s>%s</%s>' % (answers, field, text, field)), device=0)
    assert chosen('clients')[0] == 'on' and chosen('clients', who='[]') == ['off', 'not chosen on the page HTML filter']
    assert chosen('clients_exempt')[0] == 'exempt' and chosen('clients_exempt', who='[]')[0] == 'on'
    assert chosen('answer_clients', answers='<answers>1</answers>')[1] and not chosen('answer_clients', answers='<answers>1</answers>', who='[]')[1]
