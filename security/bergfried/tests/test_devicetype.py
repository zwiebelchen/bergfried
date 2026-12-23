"""
Kinds of devices from their name, their maker and the servers they ask for
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))

from lib import devices, devicetype  # noqa: E402
from lib.sources.device import Source  # noqa: E402


@pytest.mark.parametrize('name, maker, servers, expected', [
    ('BRN001BA9112233', '', (), 'printer'), ('', 'Brother industries, LTD.', (), 'printer'), ('NPI1A2B3C', 'Hewlett Packard', (), 'printer'), ('', 'Hewlett Packard', (), ''),
    ('Lars-iPhone', 'private address', (), 'mobile'), ('DESKTOP-AB12CD3', 'Intel Corporate', (), 'computer'), ('', 'Intel Corporate', (), ''),
    ('', 'Espressif Inc.', (), 'smarthome'), ('ESP_4F2A11', '', (), 'smarthome'), ('', 'Espressif Inc.', ('p2p.reolink.com',), 'camera'),
    ('LGwebOSTV', 'LG Innotek', (), 'tv'), ('', 'Samsung Electronics', ('cdn.samsungcloudsolution.com.',), 'tv'), ('', 'Samsung Electronics', (), ''),
    ('snom-300', '', (), 'phone'), ('server1', 'Super Micro', (), ''), ('', 'Beckhoff Automation GmbH', (), 'industrial'), ('', '', ('notsonos.com',), ''), ('', 'Sonos, Inc.', (), 'speaker')])
def test_kinds(name, maker, servers, expected):
    kind, why = devicetype.kind_of(name, maker, servers)
    assert kind == expected and bool(why) == bool(kind)


def test_table():
    assert set(devicetype.NAMES) == set(devicetype.KINDS) | set(devicetype.GROUPS) and all(set(v) <= set(devicetype.KINDS) for v in devicetype.GROUPS.values())


def test_policy(tmp_path):
    known = {'00:1b:a9:11:22:0%d' % i: dict(name='', maker='', last=i, first=1, addresses=['10.0.0.%d' % i], interface='lan', type=x) for i, x in enumerate(('camera', 'tv', 'printer', ''))}
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': known}))
    source = Source(str(tmp_path))
    assert source.resolve(['device:*camera']) == ({'10.0.0.0'}, []) and source.resolve(['device:*IoT', 'device:*printer'])[0] == {'10.0.0.0', '10.0.0.1', '10.0.0.2'}
    assert source.resolve(['device:*nas']) == (set(), []) and 'no kind' in source.resolve(['device:*car'])[1][0]


def test_remembered(tmp_path):
    """ what a device asked for is only looked up once an hour and stays """
    import ipaddress
    answers = {'hosts': json.dumps({'rows': [['em1', 'a4:cf:12:00:00:01', '192.168.1.9', 'Espressif Inc.']]})}
    asked = []

    def refresh(now, servers):
        def ask():
            asked.append(now)
            return servers
        devices.refresh([('lan', ipaddress.ip_network('192.168.1.0/24'))], str(tmp_path), runner=lambda x: answers['hosts'] if x == devices.HOSTS else '', now=now, asked=ask)
        return devices.load(str(tmp_path))['devices']['a4:cf:12:00:00:01']['type']
    assert refresh(1e9, {}) == 'smarthome'
    assert refresh(1e9 + 60, {'192.168.1.9': {'x.reolink.com'}}) == 'smarthome'
    assert refresh(1e9 + 3700, {'192.168.1.9': {'x.reolink.com'}}) == 'camera'
    assert refresh(1e9 + 9000, {}) == 'camera' and asked == [1e9, 1e9 + 3700, 1e9 + 9000]


@pytest.mark.parametrize('name, params, maker, expected', [
    ('MSFT 5.0', '1,3', '', 'computer'), ('MSFT 5.0 XBOX', '', 'Microsoft', 'console'), ('android-dhcp-14', '', 'private address', 'mobile'), ('android-dhcp-9', '', 'Hisense', ''),
    ('', '1,121,3,6,15,108,114,119,252,95,44,46', 'private address', 'computer'), ('', '1,121,3,6,15,108,114,119,252', 'private address', ''), ('udhcp 1.31', '1,3', '', ''),
    ('Hewlett-Packard OfficeJet', '', '', 'printer'), ('yealink', '', '', 'phone'), ('HIKVISION', '', '', 'camera')])
def test_dhcp(name, params, maker, expected):
    kind, why = devicetype.kind_of('', maker, (), (name, params))
    assert kind == expected and why.startswith('its DHCP') == bool(kind)
    # the name and the servers say more
    assert devicetype.kind_of('LGwebOSTV', maker, (), (name, params))[0] == 'tv'


def test_dhcp_remembered(tmp_path):
    """ a device asks for an address once in some days, bergfried-dpid forgets with a restart """
    import ipaddress
    stats = tmp_path / 'dpi_stats.json'

    def refresh(now):
        rows = json.dumps({'rows': [['em1', 'a4:cf:12:00:00:01', '192.168.1.9', 'Espressif Inc.']]})
        devices.refresh([('lan', ipaddress.ip_network('192.168.1.0/24'))], str(tmp_path), runner=lambda x: rows if x == devices.HOSTS else '', now=now, asked=dict)
        return devices.load(str(tmp_path))['devices']['a4:cf:12:00:00:01']['type']
    for text in ('', '[]', '{"dhcp": [1]}', '{"dhcp": null}'):
        stats.write_text(text)
        assert refresh(1e9) == 'smarthome'
    stats.write_text(json.dumps({'dhcp': [{'mac': 'a4:cf:12:00:00:01', 'class': 'HIKVISION', 'params': ''}]}))
    assert refresh(1e9 + 60) == 'camera'
    stats.unlink()
    assert refresh(1e9 + 120) == 'camera'
