"""
Networks behind interface names, with a stand-in for ifconfig.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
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
