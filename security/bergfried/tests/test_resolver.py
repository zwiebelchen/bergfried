"""
Networks behind interface names, with a stand-in for ifconfig.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))

from lib.backends.dns import NetworkResolver  # noqa: E402

IFCONFIG = """#!/bin/sh
case "$*" in
"-g openvpn") echo ovpns1; echo ovpns2;;
ovpns1) echo "        inet 10.8.0.1 --> 10.8.0.2 netmask 0xffffff00"; echo "        inet6 fe80::1%ovpns1 prefixlen 64";
        echo "        inet6 2001:db8:8::1 prefixlen 64";;
ovpns2) echo "        inet 10.9.0.1 netmask 0xffffff80";;
vtnet0) echo "        inet 203.0.113.5 netmask 0xfffffff8 broadcast 203.0.113.7";;
*) echo "ifconfig: interface $1 does not exist" >&2; exit 1;;
esac
"""


def test_groups_and_dynamic_addresses(tmp_path):
    script = tmp_path / 'ifconfig'
    script.write_text(IFCONFIG)
    script.chmod(0o755)
    resolver = NetworkResolver({'openvpn': {'if': 'openvpn'}, 'wan': {'if': 'vtnet0', 'ipaddr': 'dhcp'}, 'wireguard': {'if': 'wireguard'}},
                               ifconfig=str(script), pfctl='/nonexistent')
    assert sorted(resolver.resolve('openvpn')) == ['10.8.0.0/24', '10.9.0.0/25', '2001:db8:8::/64']
    assert resolver.resolve('wan') == ['203.0.113.0/29']
    assert resolver.resolve('wireguard') is None        # no tunnel is up


VPN = """<opnsense><interfaces><openvpn><if>openvpn</if></openvpn><wireguard><if>wireguard</if></wireguard></interfaces>
<openvpn>%s</openvpn>
<OPNsense>
<OpenVPN><Instances>
  <Instance uuid="a"><enabled>1</enabled><role>server</role><server>10.8.0.0/24</server><server_ipv6>2001:db8:8::/64</server_ipv6></Instance>
  <Instance uuid="b"><enabled>0</enabled><role>server</role><server>10.99.0.0/24</server></Instance>
  <Instance uuid="c"><enabled>1</enabled><role>client</role></Instance>
</Instances></OpenVPN>
<wireguard><server><servers><server uuid="d"><enabled>1</enabled><tunneladdress>10.7.0.1/24,2001:db8:7::1/64</tunneladdress></server></servers></server></wireguard>
<Bergfried><general><enabled>1</enabled></general></Bergfried></OPNsense></opnsense>"""


def test_tunnel_networks_of_the_configuration(tmp_path):
    from lib.config import load_policy
    from test_compiler import render
    legacy = '<openvpn-server><vpnid>1</vpnid><tunnel_network>10.6.0.0/24</tunnel_network></openvpn-server>'
    for old, expected in ((legacy, ['10.6.0.0/24', '10.8.0.0/24', '2001:db8:8::/64']), ('', ['10.8.0.0/24', '2001:db8:8::/64'])):
        interfaces = load_policy(render(tmp_path, VPN % old))['interfaces']
        resolver = NetworkResolver(interfaces, ifconfig='/nonexistent', pfctl='/nonexistent')
        assert sorted(resolver.resolve('openvpn')) == expected
        assert sorted(resolver.resolve('wireguard')) == ['10.7.0.0/24', '2001:db8:7::/64']


def test_prefix_of_the_provider(tmp_path):
    """ fixed IPv4 address, IPv6 with "track interface" """
    script = tmp_path / 'ifconfig'
    script.write_text(IFCONFIG)
    script.chmod(0o755)

    def lan(**more):
        return NetworkResolver({'lan': dict({'if': 'ovpns1', 'ipaddr': '192.168.1.1', 'subnet': '24'}, **more)}, ifconfig=str(script), pfctl='/nonexistent').resolve('lan')
    assert lan(ipaddrv6='track6') == ['192.168.1.0/24', '2001:db8:8::/64']
    assert lan(ipaddrv6='') == lan() == ['192.168.1.0/24']
    assert lan(ipaddrv6='fd00::1', subnetv6='64') == ['192.168.1.0/24', 'fd00::/64']
