"""
Tests for the DNS backend and the DNSBL handler (bergfried_bl.py).
The OPNsense DNSBL package is replaced by a minimal stand-in that offers
the same base class interface.
"""
import importlib
import json
import io
import os
import uuid
import shutil
import sys
import textwrap

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'src', 'opnsense')
sys.path.insert(0, os.path.join(SRC, 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib.compiler import compile_policy  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from test_compiler import render  # noqa: E402

CONFIG = """
<opnsense>
<interfaces>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
  <opt1><if>vtnet2</if><ipaddr>dhcp</ipaddr></opt1>
</interfaces>
<OPNsense><Bergfried>
  <general><enabled>1</enabled>
    <allowlist>good.example.net,*.cdn.example.org</allowlist>
    <dns_forwarders>192.168.40.50</dns_forwarders>
  </general>
  <objects>
    <object uuid="aaaaaaaa-0000-0000-0000-000000000001">
      <enabled>1</enabled><name>Social</name><domains>*.facebook.com,tiktok.com</domains>
    </object>
    <object uuid="aaaaaaaa-0000-0000-0000-000000000002">
      <enabled>1</enabled><name>Allowed</name><domains>m.facebook.com</domains>
    </object>
  </objects>
  <policies>
    <policy uuid="bbbbbbbb-0000-0000-0000-000000000001">
      <enabled>1</enabled><sequence>10</sequence><action>pass</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>any</network>
      <selectors>custom:aaaaaaaa-0000-0000-0000-000000000002</selectors>
    </policy>
    <policy uuid="bbbbbbbb-0000-0000-0000-000000000002">
      <enabled>1</enabled><sequence>20</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>lan</network>
      <selectors>custom:aaaaaaaa-0000-0000-0000-000000000001</selectors><description>No social</description>
    </policy>
    <policy uuid="bbbbbbbb-0000-0000-0000-000000000003">
      <enabled>1</enabled><sequence>30</sequence><action>reject</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>kids</network>
      <selectors>custom:aaaaaaaa-0000-0000-0000-000000000001</selectors>
    </policy>
    <policy uuid="bbbbbbbb-0000-0000-0000-000000000004">
      <enabled>1</enabled><sequence>40</sequence><action>block</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet46</ipprotocol><network>unknown_alias</network>
      <selectors>custom:aaaaaaaa-0000-0000-0000-000000000001</selectors>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
"""


class FakeResolver(NetworkResolver):
    def _alias(self, name):
        return {'kids': ['192.168.40.128/26']}.get(name)


def compile_dns(tmp_path):
    state = tmp_path / 'state'
    status, _ = compile_policy(render(tmp_path, CONFIG), str(state),
                               dns_resolver=FakeResolver({'lan': {'ipaddr': '192.168.40.1', 'subnet': '24'}}))
    return status, json.loads((state / 'dns_policies.json').read_text())


def test_dns_policies(tmp_path):
    status, dns = compile_dns(tmp_path)
    policies = {p['uuid'][-1]: p for p in dns['policies']}
    # Unbound writes the id into its statistics: anything else than a UUID ends the logger of OPNsense
    assert len(set(str(uuid.UUID(p['id'])) for p in dns['policies'])) == 2
    assert sorted(policies) == ['2', '3']  # pass policy and unresolvable network are not DNS policies
    assert policies['2']['source_nets'] == ['192.168.40.0/24']
    assert policies['2']['rcode'] == 'NOERROR'
    assert policies['2']['domains'] == ['*.facebook.com', 'tiktok.com']
    assert policies['3']['source_nets'] == ['192.168.40.128/26']
    assert policies['3']['rcode'] == 'NXDOMAIN'
    # pass policy and allowlist become the passlist
    for pattern in [r'^m\.facebook\.com$', r'^good\.example\.net$', r'(.*\.)?cdn\.example\.org$']:
        assert pattern in dns['passlist'].split('|')

    by_uuid = {u[-1]: s for u, s in status['policies'].items()}
    assert by_uuid['2']['layers'] == ['dns']
    assert not any('forwarder' in w for w in by_uuid['2']['warnings'])  # forwarder is inside lan
    assert any('forwarder 192.168.40.50' in w for w in by_uuid['3']['warnings'])      # but not inside kids
    assert any('can not be translated' in w for w in by_uuid['4']['warnings'])
    assert status['dns_changed'] is True


def test_dns_unchanged_second_run(tmp_path):
    compile_dns(tmp_path)
    status, _ = compile_dns(tmp_path)
    assert status['dns_changed'] is False


def test_resolver_interface_and_host():
    resolver = NetworkResolver({'lan': {'ipaddr': '192.168.40.1', 'subnet': '24', 'ipaddrv6': '2001:db8::1',
                                        'subnetv6': '64'}}, pfctl='/nonexistent', ifconfig='/nonexistent')
    assert resolver.resolve('any') == []
    assert resolver.resolve('10.0.0.0/8') == ['10.0.0.0/8']
    assert resolver.resolve('lan') == ['192.168.40.0/24', '2001:db8::/64']
    assert resolver.resolve('lanip') == ['192.168.40.1/32', '2001:db8::1/128']
    assert resolver.resolve('missing') is None


@pytest.fixture
def handler_module(tmp_path, monkeypatch):
    """ minimal stand-in for /usr/local/opnsense/scripts/unbound/blocklists """
    pkg = tmp_path / 'blocklists'
    pkg.mkdir()
    (pkg / '__init__.py').write_text(textwrap.dedent('''
        import os, re
        class BaseBlocklistHandler:
            def __init__(self, config=None):
                self.config = config
                self.priority = 0
                self.domain_pattern = re.compile(
                    r'^(\\*\\.){,1}(([\\da-zA-Z_])([_\\w-]{,62})\\.){,127}(([\\da-zA-Z])[_\\w-]{,61})'
                    r'?([\\da-zA-Z]\\.((xn\\-\\-[a-zA-Z\\d]+)|([a-zA-Z\\d]{2,})))$'
                )
                assert not os.path.exists(config)
    '''))
    shutil.copy(os.path.join(SRC, 'scripts', 'unbound', 'blocklists', 'bergfried_bl.py'), pkg / 'bergfried_bl.py')
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in [x for x in sys.modules if x == 'blocklists' or x.startswith('blocklists.')]:
        del sys.modules[name]
    return importlib.import_module('blocklists.bergfried_bl')


@pytest.mark.skipif(not os.environ.get('OPNSENSE_CORE'), reason='OPNSENSE_CORE missing')
def test_statistics_of_opnsense(tmp_path, monkeypatch):
    """ a blocked name goes through the original logger into the original database """
    pytest.importorskip('duckdb')
    pytest.importorskip('pandas')
    scripts = os.path.join(os.environ['OPNSENSE_CORE'], 'src/opnsense')
    text = open(os.path.join(scripts, 'scripts/unbound/logger.py')).read().replace('/usr/local/opnsense/site-python', os.path.join(scripts, 'site-python'))
    module = {'__name__': 'logger'}
    exec(compile(text, 'logger.py', 'exec'), module)
    _, dns = compile_dns(tmp_path)
    reader = module['DNSReader'](None, str(tmp_path / 'unbound.duckdb'), 0, None)
    reader._setup_db()
    reader.fd = io.StringIO('%s|1800000000|192.168.40.23|ip4|A|www.tiktok.com.|1|0|%s|0|1|0|0\n' % (dns['policies'][0]['id'], dns['policies'][0]['description']))
    assert reader._read(None, None)
    import duckdb
    assert duckdb.connect(str(tmp_path / 'unbound.duckdb')).execute('SELECT domain, blocklist FROM query').fetchall() == [('www.tiktok.com.', 'Bergfried: No social')]


def test_handler(tmp_path, handler_module):
    _, dns = compile_dns(tmp_path)
    listfile = tmp_path / 'ads.txt'
    listfile.write_text('ads.example.com\n*.track.example.com\nnot a domain\n\n')
    dns['policies'][0]['domain_files'] = [{'path': str(listfile), 'wildcard': True, 'name': 'ads:multi'}]
    policy_file = tmp_path / 'dns_policies.json'
    policy_file.write_text(json.dumps(dns))
    handler_module.BERGFRIED_DNS_POLICIES = str(policy_file)

    handler = handler_module.BergfriedBlocklistHandler()
    policies = handler.get_policies()
    assert [p['source_nets'] for p in policies] == [['192.168.40.0/24'], ['192.168.40.128/26']]
    assert all(p['passlist'] == dns['passlist'] for p in policies)

    entries = list(handler.blocklists_iter())
    first = dns['policies'][0]['id']
    assert ('facebook.com', first, {'bl': 'Bergfried: No social', 'wildcard': True}) in entries
    assert ('tiktok.com', first, {'bl': 'Bergfried: No social', 'wildcard': False}) in entries
    assert ('ads.example.com', first, {'bl': 'Bergfried: No social (ads:multi)', 'wildcard': True}) in entries
    assert ('track.example.com', first, {'bl': 'Bergfried: No social (ads:multi)', 'wildcard': True}) in entries
    assert not any(e[0].startswith('not') for e in entries)
