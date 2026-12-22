""" devices in the internal networks """
import ipaddress
import json
import os
import sys
import time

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
    event = devices.events(new, NOW)[0]
    assert event['detail'] == 'new device pixel-9 6e:00:00:00:00:07 (private address) in lan' and event['src'] == '192.168.40.50'
    # known from now on, also without a lease
    assert devices.refresh(NETWORKS, str(tmp_path), runner(rows + phone), NOW + 600) == []
    known = devices.by_address(str(tmp_path))
    assert known['fd00:40::7']['name'] == 'pixel-9' and known['192.168.40.20'] == dict(
        known['192.168.40.20'], name='', maker='Brother industries, LTD.', first=NOW)
    # forgotten after 90 days
    devices.refresh(NETWORKS, str(tmp_path), runner([PRINTER]), NOW + 91 * 86400)
    assert list(devices.load(str(tmp_path))['devices']) == ['00:1b:a9:11:22:33']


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
    assert 'fd00:40::5' not in found
