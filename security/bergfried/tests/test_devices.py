""" devices in the internal networks """
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib import devices  # noqa: E402
from test_overview import overview  # noqa: E402

NOW = 1_800_000_000
NETWORKS = [('lan', ipaddress.ip_network('192.168.40.0/24')), ('lan', ipaddress.ip_network('fd00:40::/64'))]


def runner(rows, dnsmasq=(), kea=()):
    def run(args):
        if 'ifconfig' in args[0]:
            return 'igb0: flags\n\tether 00:0d:b9:00:00:01\n'
        if 'list_hosts' in args[0]:
            return json.dumps({'source': 'arp-ndp', 'rows': rows})
        return json.dumps({'records': list(dnsmasq if 'dnsmasq' in args[0] else kea)})
    return run


PRINTER = ['igb0', '00:1B:A9:11:22:33', '192.168.40.20', 'Brother industries, LTD.', '', '']


def test_devices(tmp_path):
    rows = [PRINTER, ['igb0', '00:0d:b9:00:00:01', '192.168.40.1', 'PC Engines', '', ''],
            ['igb1', '00:11:22:33:44:55', '198.51.100.1', 'Provider', '', ''], ['igb0', '00:00:5e:00:01:05', '192.168.40.254', '', '', '']]
    # the first time everything is new, that says nothing
    assert devices.refresh(NETWORKS, str(tmp_path), runner(rows), NOW) == []
    assert list(devices.load(str(tmp_path))['devices']) == ['00:1b:a9:11:22:33']
    # a telephone arrives, with a name from DHCP
    phone = [['igb0', '6e:00:00:00:00:07', '192.168.40.50', '', '', ''], ['igb0', '6e:00:00:00:00:07', 'fd00:40::7', '', '', '']]
    lease = [{'hwaddr': '6E:00:00:00:00:07', 'hostname': 'pixel-9.'}, {'hwaddr': '00:1b:a9:11:22:33', 'hostname': '<script>'}]
    new = devices.refresh(NETWORKS, str(tmp_path), runner(rows + phone, kea=lease), NOW + 300)
    assert [(x['mac'], x['name'], x['maker'], x['addresses']) for x in new] == [
        ('6e:00:00:00:00:07', 'pixel-9', 'private address', ['192.168.40.50', 'fd00:40::7'])]
    event = devices.events(new, now=NOW)[0]
    assert event['detail'] == 'new device pixel-9 6e:00:00:00:00:07 (private address) in lan' and event['src'] == '192.168.40.50'
    # known from now on, also without a lease
    assert devices.refresh(NETWORKS, str(tmp_path), runner(rows + phone), NOW + 600) == []
    known = devices.by_address(str(tmp_path))
    assert known['fd00:40::7']['name'] == 'pixel-9' and known['192.168.40.20'] == dict(
        known['192.168.40.20'], name='', maker='Brother industries, LTD.', first=NOW)
    # forgotten after 90 days
    devices.refresh(NETWORKS, str(tmp_path), runner([PRINTER]), NOW + 91 * 86400)
    assert list(devices.load(str(tmp_path))['devices']) == ['00:1b:a9:11:22:33']


def test_policy_for_a_device(tmp_path):
    from lib.sources import load_sources
    source = load_sources(str(tmp_path))['device']
    assert source.resolve(['device:printer']) == (set(), ['device "printer" is not in the network'])
    item = {'maker': '', 'interface': 'lan', 'first': NOW}
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {
        '00:1b:a9:11:22:33': dict(item, name='Printer.lan', addresses=['192.168.40.20', 'fd00:40::5'], last=NOW),
        '6e:00:00:00:00:07': dict(item, name='tv', addresses=['192.168.40.50'], last=NOW - 50),
        # had the address of the television before
        '6e:00:00:00:00:08': dict(item, name='tv', addresses=['192.168.40.50', 'fd00:40::8'], last=NOW - 99)}}))
    source = load_sources(str(tmp_path))['device']
    for entry in ('device:printer', 'device:PRINTER.lan', 'device:00-1b-a9-11-22-33', 'device:001BA9112233', 'device:00:1b:a9:11:22:33'):
        assert source.resolve([entry]) == ({'192.168.40.20', 'fd00:40::5'}, []), entry
    assert source.resolve(['device:6e-00-00-00-00-08']) == ({'fd00:40::8'}, [])
    assert source.resolve(['device:tv']) == ({'192.168.40.50', 'fd00:40::8'}, ['2 devices are called "tv"'])


def test_approval(tmp_path):
    item = {'maker': '', 'first': NOW, 'last': NOW, 'name': ''}
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {
        '00:00:00:00:00:01': dict(item, interface='lan', addresses=['192.168.40.20', 'fd00:40::5']),
        '00:00:00:00:00:02': dict(item, interface='lan', addresses=['192.168.40.30', 'fd00:40::6']),
        '00:00:00:00:00:03': dict(item, interface='opt1', addresses=['192.168.50.30'])}}))
    pfctl = tmp_path / 'pfctl'
    pfctl.write_text('#!/bin/sh\necho "$@" >> %s/calls\n' % tmp_path)
    pfctl.chmod(0o755)

    def calls():
        text = (tmp_path / 'calls').read_text().splitlines() if (tmp_path / 'calls').exists() else []
        (tmp_path / 'calls').write_text('')
        return text
    settings = {'enabled': True, 'approval': 'internet', 'approval_interfaces': ['lan'], 'approved': []}
    # nobody is approved yet: nobody is locked out
    assert devices.restrict(settings, str(tmp_path), str(pfctl)) == set() and calls() == []
    settings['approved'] = ['00:00:00:00:00:01']
    assert devices.restrict(settings, str(tmp_path), str(pfctl)) == {'192.168.40.30', 'fd00:40::6'}
    assert sorted(calls()) == ['-k 192.168.40.30', '-k fd00:40::6', '-t bergfried_newdevices -T replace -f %s/newdevices.txt' % tmp_path]
    assert (tmp_path / 'newdevices.txt').read_text() == '192.168.40.30\nfd00:40::6\n'
    # the same again: connections stay, the table is only made sure of
    assert devices.restrict(settings, str(tmp_path), str(pfctl)) == set() and len(calls()) == 1
    new = [{'mac': '00:00:00:00:00:02', 'name': 'tv', 'maker': '', 'interface': 'lan', 'addresses': ['192.168.40.30']}]
    assert devices.events(new, settings)[0]['detail'].endswith('in lan, waits for approval')
    # approved: free again
    settings['approved'].append('00:00:00:00:00:02')
    devices.restrict(settings, str(tmp_path), str(pfctl))
    assert (tmp_path / 'newdevices.txt').read_text() == '' and len(calls()) == 1
    settings['approved'].pop()
    devices.restrict(settings, str(tmp_path), None)
    devices.restrict(dict(settings, approval='off'), str(tmp_path), None)
    assert (tmp_path / 'newdevices.txt').read_text() == ''


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or not os.access('/var/db', os.W_OK), reason='PHP or OPNSENSE_CORE missing')
def test_rules_of_pf(tmp_path):
    """ the rules for devices without an approval, made by the original classes of OPNsense """
    os.makedirs('/var/db/bergfried', exist_ok=True)

    def rules(mode):
        (tmp_path / 'config.xml').write_text('<opnsense><OPNsense><Bergfried><general><enabled>1</enabled></general><devices><enabled>1</enabled><approval>%s</approval>'
                                             '<approval_interfaces>lan</approval_interfaces></devices></Bergfried></OPNsense></opnsense>' % mode)
        result = subprocess.run(['php', os.path.join(HERE, 'rules_harness.php'), os.environ['OPNSENSE_CORE'],
                                 os.path.join(HERE, '..', 'src/etc/inc/plugins.inc.d/bergfried.inc'), 'bergfried_newdevices_firewall', str(tmp_path / 'config.xml')],
                                capture_output=True, text=True)
        assert not result.stderr, result.stderr
        return [y for x in result.stdout.splitlines() for y in [x.strip()] if y]
    assert rules('off') == []
    lines = rules('none')
    assert lines[0] == 'table bergfried_newdevices' and any('port {53}' in x and 'pass' in x for x in lines)
    assert [x for x in lines if 'block' in x and 'to {any}' in x]
    lines = rules('internet')
    # web traffic goes to these rules and not to the web proxy, before anything is redirected
    assert len([x for x in lines if 'no rdr on vtnet1' in x and '<bergfried_newdevices>' in x]) == 4
    lines = [x for x in lines if ' block ' in x]
    for target in ('(self)', '10.0.0.0/8', '192.168.40.0/24', 'fc00::/7', '2001:db8:40::/64'):
        found = [x for x in lines if '{%s}' % target in x]
        assert found and all('quick' in x and '<bergfried_newdevices>' in x for x in found), (target, lines)
    assert not [x for x in lines if '{any}' in x.split(' to ')[1] or 'fe80' in x]


def test_approval_settings(tmp_path):
    from test_compiler import render
    from lib.config import load_policy
    xml = """<opnsense><OPNsense><Bergfried><general><enabled>1</enabled></general><devices><enabled>1</enabled><approval>%s</approval>
      <approval_interfaces>lan</approval_interfaces><approved>00:1b:a9:11:22:33,6e:00:00:00:00:07</approved></devices></Bergfried></OPNsense></opnsense>"""
    found = load_policy(render(tmp_path, xml % 'none'))['devices']
    assert found == {'enabled': True, 'report': True, 'mail': False, 'approval': 'none', 'approval_interfaces': ['lan'],
                     'approved': ['00:1b:a9:11:22:33', '6e:00:00:00:00:07']}
    assert load_policy(render(tmp_path, xml % 'strange'))['devices']['approval'] == 'off'


def test_mail_for_new_devices():
    from lib import mail
    settings = {'recipients': ['a@example.com'], 'sender': 'b@example.com', 'language': 'de', 'server': {'hosts': ['mx']}}
    event = {'src': '192.168.40.30', 'detail': 'new device tv'}
    letter = mail.new_devices(settings, [event], 'fw')
    assert letter['Subject'] == 'fw: Neue Geräte im Netz' and '192.168.40.30' in letter.as_string()
    assert mail.new_devices(settings, [], 'fw') is None and mail.new_devices(dict(settings, recipients=[]), [event], 'fw') is None


def test_compiled_policy(tmp_path):
    from lib.compiler import compile_policy
    from test_compiler import render
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {'00:1b:a9:11:22:33': {
        'name': 'printer', 'maker': '', 'interface': 'lan', 'first': NOW, 'addresses': ['192.168.40.20'], 'last': NOW}}}))
    policy = '''<opnsense><OPNsense><Bergfried><general><enabled>1</enabled></general>
      <objects><object uuid="o"><enabled>1</enabled><name>cloud</name><type>network</type><content>203.0.113.0/24</content></object></objects>
      <policies>%s</policies></Bergfried></OPNsense></opnsense>''' % ''.join('''<policy uuid="p%d"><enabled>1</enabled><sequence>%d</sequence><action>block</action>
      <traffic>outbound</traffic><interfaces>lan</interfaces><network>any</network><users>device:%s</users><selectors>custom:cloud</selectors></policy>''' % (
        i, i, x) for i, x in enumerate(('printer', 'gone'), 1))
    status, _ = compile_policy(render(tmp_path, policy), str(tmp_path))
    first, second = status['policies']['p1'], status['policies']['p2']
    assert first['users'] == 1 and not [x for x in first['warnings'] if 'device' in x], first
    assert second['users'] == 0 and 'none of these devices is in the network' in second['warnings'], second


def test_nothing_known(tmp_path):
    """ OPNsense answers with nothing: no baseline, or everything would be new the next time """
    assert devices.refresh(NETWORKS, str(tmp_path), lambda args: '', NOW) == []
    assert devices.load(str(tmp_path)) is None
    assert devices.refresh(NETWORKS, str(tmp_path), runner([PRINTER]), NOW) == []


def test_discovery_times(tmp_path):
    row = PRINTER[:4] + ['2027-01-01T00:00:00Z', '2027-01-15T07:00:00Z']
    devices.refresh(NETWORKS, str(tmp_path), runner([row]), NOW)
    assert devices.load(str(tmp_path))['devices']['00:1b:a9:11:22:33']['last'] == 1799996400


def test_in_the_overview(tmp_path):
    now = time.time()
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {'00:1b:a9:11:22:33': {
        'name': 'printer', 'maker': 'Brother', 'interface': 'lan', 'addresses': ['192.168.40.20', 'fd00:40::5'], 'first': now, 'last': now}}}))
    found = {x['address']: x for x in overview(tmp_path)['devices']}
    assert found['192.168.40.20']['name'] == 'printer' and found['192.168.40.20']['interface'] == 'lan'
    assert 'fd00:40::5' not in found and found['192.168.40.20']['mac'] == '00:1b:a9:11:22:33'
