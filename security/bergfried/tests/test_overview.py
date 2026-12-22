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
    return Overview(policy, resolver, str(tmp_path), {'10.10.12.2': {'user': 'lars'}}, str(tmp_path / 'stats.json'), now=1000).build()


def states(item):
    return {k: v[0] for k, v in item['protection'].items()}


def test_networks_and_devices(tmp_path):
    data = overview(tmp_path)
    assert [(x['interface'], x['network']) for x in data['networks']] == [('lan', '192.168.40.0/24'), ('openvpn', '10.10.12.0/24')]
    lan, vpn = data['networks']
    assert states(vpn) == {'ads': 'off', 'apps': 'on', 'threat': 'on', 'dns': 'off', 'decrypt': 'on', 'html': 'on', 'malware': 'off',
                           'attacks': 'on', 'search': 'off'}
    assert vpn['protection']['apps'][1] == '2 blocked' and vpn['protection']['attacks'][1] == 'clients, only reports (decrypted traffic)'
    assert states(lan)['ads'] == 'on' and states(lan)['html'] == 'off' and lan['protection']['attacks'][1] == 'clients, only reports (network)'
    assert lan['protection']['html'][1] == 'needs decryption'
    phone, exempt = data['devices']
    assert (phone['address'], phone['user'], phone['interface'], phone['pages'], phone['blocked']) == ('10.10.12.2', 'lars', 'openvpn', 33, 51)
    assert states(phone)['html'] == 'on' and states(exempt)['decrypt'] == states(exempt)['html'] == 'off'


def test_what_does_not_work(tmp_path):
    vpn = overview(tmp_path, stats={'updated': 990, 'hide_rules': 0, 'block_rules': 0})['networks'][1]['protection']
    assert vpn['html'] == ['part', 'no rules loaded']
    vpn = overview(tmp_path, stats={'updated': 100, 'hide_rules': 5})['networks'][1]['protection']
    assert vpn['html'] == ['part', 'the service does not run'] and vpn['attacks'][0] == 'part'
    vpn = overview(tmp_path, tls={'active': False, 'enabled': True, 'problems': ['the web proxy is disabled']})['networks'][1]['protection']
    assert vpn['decrypt'] == ['part', 'the web proxy is disabled'] and vpn['html'] == ['off', 'needs decryption']


def test_html_filter_for_some(tmp_path):
    def html(extra):
        data = overview(tmp_path, CONFIG.replace('<ips>1</ips></Berg', '<ips>1</ips>%s</Berg' % extra))
        return data['networks'][1]['protection']['html'], data['devices'][0]['protection']['html']
    other = ['off', 'not chosen on the page HTML filter']
    assert html('<clients>10.10.12.2,192.168.40.0/24</clients>') == (other, ['on', ''])
    assert html('<clients_exempt>10.10.12.2</clients_exempt>') == (['on', ''], other)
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
        assert data['networks'][1]['protection'][key] == ['part', 'broken']
        assert data['checks'] == [{'name': name, 'failed': True, 'detail': 'broken', 'since': 900, 'passes': key == 'attacks'}]
