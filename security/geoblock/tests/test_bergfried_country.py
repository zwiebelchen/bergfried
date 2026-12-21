"""
Tests for the Bergfried "country" provider shipped with os-geoblock.
Needs the Bergfried core from the same repository (security/bergfried).
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
GEOBLOCK = os.path.join(HERE, '..', 'src', 'opnsense')
BERGFRIED = os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense')
sys.path.insert(0, os.path.join(BERGFRIED, 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(BERGFRIED, '..', '..', 'tests'))

import lib.providers  # noqa: E402

# on a firewall both packages install into the same directory, here we extend the package path
lib.providers.__path__.append(os.path.join(GEOBLOCK, 'scripts', 'bergfried', 'lib', 'providers'))

from lib.compiler import compile_policy  # noqa: E402
from test_compiler import render  # noqa: E402

POLICY = """
<opnsense><OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <policies>
    <policy uuid="33333333-aaaa-bbbb-cccc-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>block</action><traffic>inbound</traffic>
      <interfaces>wan</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>country:CN,country:RU,country:XX1</selectors><log>1</log>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
"""


@pytest.fixture
def geoblock(tmp_path, monkeypatch):
    db = tmp_path / 'geoblock'
    for proto, cc, nets in [('IPv4', 'CN', ['1.0.1.0/24', '1.0.2.0/23']), ('IPv6', 'CN', ['2001:250::/35']),
                            ('IPv4', 'DE', ['85.0.0.0/8'])]:
        (db / 'data' / 'ipdeny' / proto).mkdir(parents=True, exist_ok=True)
        (db / 'data' / 'ipdeny' / proto / cc).write_text('\n'.join(nets) + '\n')
    conf = tmp_path / 'geoblock.conf'
    conf.write_text('[general]\nenabled=1\nsource=ipdeny\n')
    monkeypatch.setenv('GEOBLOCK_DBDIR', str(db))
    monkeypatch.setenv('GEOBLOCK_CONFIG', str(conf))
    monkeypatch.setenv('BERGFRIED_GEOBLOCKCTL',
                       os.path.join(GEOBLOCK, 'scripts', 'OPNsense', 'GeoBlock', 'geoblockctl.py'))
    return db


def test_catalog_is_valid():
    data = json.load(open(os.path.join(GEOBLOCK, 'data', 'bergfried', 'catalog', 'country.json')))
    assert data['prefix'] == 'country'
    assert data['items']['DE'] == 'Germany'
    assert all(len(key) == 2 and key.isupper() for key in data['items'])


def test_country_policy(tmp_path, geoblock):
    status, _ = compile_policy(render(tmp_path, POLICY), str(tmp_path / 'state'))
    assert 'country' in status['providers']
    rules = json.loads((tmp_path / 'state' / 'pf_rules.json').read_text())['rules']
    table = (tmp_path / 'state' / 'tables' / ('%s.txt' % rules[0]['table'])).read_text().split()
    assert table == ['1.0.1.0/24', '1.0.2.0/23', '2001:250::/35']
    warnings = status['policies'][rules[0]['uuid']]['warnings']
    assert any('RU: no networks' in w for w in warnings)
    assert any('country:XX1: unknown selector' in w for w in warnings)


def test_country_without_data(tmp_path, geoblock, monkeypatch):
    monkeypatch.setenv('GEOBLOCK_DBDIR', str(tmp_path / 'empty'))
    status, _ = compile_policy(render(tmp_path, POLICY), str(tmp_path / 'state'))
    warnings = list(status['policies'].values())[0]['warnings']
    assert any('no country data yet' in w for w in warnings)
