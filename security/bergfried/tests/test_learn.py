"""
Addresses of applications learned from the DNS cache, gateway and bandwidth
per policy.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

import lib.backends.pf  # noqa: E402
from lib.backends.pf import PfBackend  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.learn import KEEP, learn, match, parse_cache  # noqa: E402
from test_compiler import render  # noqa: E402

lib.backends.pf.PFCTL = 'true'
UUID = 'aaaaaaaa-0000-0000-0000-000000000001'
CONFIG = """
<opnsense><OPNsense><Bergfried>
  <general><enabled>1</enabled></general>
  <objects>
    <object uuid="bbbbbbbb-0000-0000-0000-000000000001"><enabled>1</enabled><name>Meetings</name>
      <domains>*.meet.example,exact.example</domains><networks>198.51.100.0/24</networks></object>
  </objects>
  <policies>
    <policy uuid="%s">
      <enabled>1</enabled><sequence>10</sequence><action>pass</action><traffic>outbound</traffic>
      <interfaces>lan</interfaces><ipprotocol>inet</ipprotocol><network>any</network>
      <selectors>custom:bbbbbbbb-0000-0000-0000-000000000001</selectors>
      <gateway>WAN_GROUP</gateway><shaper_up>pipe-up</shaper_up><shaper_down>pipe-down</shaper_down>
    </policy>
  </policies>
</Bergfried></OPNsense></opnsense>
""" % UUID

# excerpt of "unbound-control dump_cache"
CACHE = """START_RRSET_CACHE
;rrset 291 2 0 8 0
www.meet.example.	291	IN	CNAME	edge.cdn.example.
;rrset 51 2 0 8 0
edge.cdn.example.	51	IN	A	8.8.4.10
edge.cdn.example.	51	IN	A	8.8.4.11
;rrset 51 1 0 8 0
edge.cdn.example.	51	IN	AAAA	2001:4860::10
other.cdn.example.	51	IN	A	8.8.4.99
exact.example.	10	IN	A	9.9.9.10
sub.exact.example.	10	IN	A	9.9.9.11
blocked.meet.example.	10	IN	A	0.0.0.0
intern.meet.example.	10	IN	A	192.168.1.5
notmeet.example.	10	IN	A	9.9.9.12
loop.meet.example.	10	IN	CNAME	loop.meet.example.
END_RRSET_CACHE
START_MSG_CACHE
msg www.meet.example. IN A 33152 1 291 3 1 0 0
www.meet.example. IN CNAME 0
edge.cdn.example. IN A 0
END_MSG_CACHE
EOF""".split('\n')


def test_match():
    addresses, aliases = parse_cache(CACHE)
    assert match(['*.meet.example', 'exact.example'], addresses, aliases) == \
        {'8.8.4.10', '8.8.4.11', '2001:4860::10', '9.9.9.10'}


def compile_and_rules(tmp_path, xml=CONFIG):
    state = tmp_path / 'state'
    status, _ = compile_policy(render(tmp_path, xml), str(state))
    rules = json.loads((state / 'pf_rules.json').read_text())['rules']
    return status['policies'][UUID], rules, state


def test_policy(tmp_path):
    item, rules, state = compile_and_rules(tmp_path)
    assert 'pf' in item['layers'] and any('seen yet' in x for x in item['warnings'])
    rule = rules[0]['rule']
    assert rule['gateway'] == 'WAN_GROUP' and rule['shaper1'] == 'pipe-up' and rule['shaper2'] == 'pipe-down'
    table = state / 'tables' / ('%s.txt' % rules[0]['table'])
    assert table.read_text() == '198.51.100.0/24\n'

    # learn live: IPv4 only policy, the full list stays in learned.json
    assert learn(str(state), CACHE, now=1000) == {UUID}
    learned = json.loads((state / 'learned.json').read_text())
    assert len(learned[UUID]) == 4
    PfBackend(str(state)).update_learned({UUID}, learned)
    assert table.read_text().split() == ['198.51.100.0/24', '8.8.4.10', '8.8.4.11', '9.9.9.10']
    assert learn(str(state), CACHE, now=1010) == set()
    # addresses not seen any longer go
    assert learn(str(state), [], now=1010 + KEEP + 1) == {UUID}
    PfBackend(str(state)).update_learned({UUID}, json.loads((state / 'learned.json').read_text()))
    assert table.read_text() == '198.51.100.0/24\n'


def test_compile_keeps_learned(tmp_path):
    import time
    _, rules, state = compile_and_rules(tmp_path)
    learn(str(state), CACHE, now=time.time())
    item, rules, state = compile_and_rules(tmp_path)
    assert item['warnings'] == [] and item['entries'] >= 4
    assert '8.8.4.10' in (state / 'tables' / ('%s.txt' % rules[0]['table'])).read_text()
    # names of a pass policy are exceptions of the DNS layer
    assert 'meet' in json.loads((state / 'dns_policies.json').read_text())['passlist']


def test_block_policies_do_not_learn(tmp_path):
    xml = CONFIG.replace('<action>pass</action>', '<action>block</action>')
    item, rules, state = compile_and_rules(tmp_path, xml)
    assert not (state / 'learn.json').exists()
    assert 'gateway' not in rules[0]['rule'] and 'shaper1' not in rules[0]['rule']
    # switching from pass to block forgets the addresses
    compile_and_rules(tmp_path)
    learn(str(state), CACHE)
    item, rules, state = compile_and_rules(tmp_path, xml)
    assert '8.8.4.10' not in (state / 'tables' / ('%s.txt' % rules[0]['table'])).read_text()


def test_real_unbound(tmp_path):
    """ the cache of a real Unbound, answers come from a second one """
    import shutil
    import socket
    import subprocess
    import time
    import pytest
    if not all(shutil.which(x) for x in ('unbound', 'unbound-control', 'dig')):
        pytest.skip('unbound or dig not installed')
    import lib.learn
    ports = []
    socks = [socket.socket() for _ in range(3)]
    for sock in socks:
        sock.bind(('127.0.0.1', 0))
        ports.append(sock.getsockname()[1])
    for sock in socks:
        sock.close()
    base = 'server:\n  interface: 127.0.0.1\n  port: %d\n  chroot: ""\n  username: ""\n  directory: "' + str(tmp_path) + \
        '"\n  pidfile: ""\n  use-syslog: no\n  do-daemonize: no\n  do-not-query-localhost: no\n  module-config: "iterator"\n'
    (tmp_path / 'up.conf').write_text(base % ports[0] + '  local-zone: "example." static\n'
                                      '  local-data: "www.meet.example. 300 IN CNAME edge.cdn.example."\n'
                                      '  local-data: "edge.cdn.example. 300 IN A 8.8.4.10"\n'
                                      '  local-data: "edge.cdn.example. 300 IN AAAA 2001:4860::10"\n')
    (tmp_path / 'main.conf').write_text(base % ports[1] + 'remote-control:\n  control-enable: yes\n  control-use-cert: no\n'
                                        '  control-interface: 127.0.0.1\n  control-port: %d\n'
                                        'forward-zone:\n  name: "."\n  forward-addr: 127.0.0.1@%d\n' % (ports[2], ports[0]))
    binary = str(tmp_path / 'unbound')      # copy: AppArmor on the CI runner
    shutil.copy(shutil.which('unbound'), binary)
    servers = [subprocess.Popen([binary, '-c', str(tmp_path / x)], stderr=subprocess.DEVNULL) for x in ('up.conf', 'main.conf')]
    try:
        time.sleep(1)
        for kind in ('A', 'AAAA'):
            subprocess.run(['dig', '@127.0.0.1', '-p', str(ports[1]), 'www.meet.example', kind], capture_output=True)
        control = ['unbound-control', '-c', str(tmp_path / 'main.conf'), 'dump_cache']
        lib.learn.UNBOUND_CONTROL, saved = control, lib.learn.UNBOUND_CONTROL
        lines = lib.learn.dump_cache()
        lib.learn.UNBOUND_CONTROL = saved
        assert match(['*.meet.example'], *parse_cache(lines)) == {'8.8.4.10', '2001:4860::10'}, lines
    finally:
        for server in servers:
            server.terminate()
            server.wait()


def test_look_up(tmp_path):
    """ ask a real Unbound for names that it does not cache """
    import shutil
    import socket
    import subprocess
    import time
    import pytest
    pytest.importorskip('dns')
    if not shutil.which('unbound'):
        pytest.skip('unbound not installed')
    from lib.learn import look_up
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    (tmp_path / 'u.conf').write_text(
        'server:\n  interface: 127.0.0.1\n  port: %d\n  chroot: ""\n  username: ""\n  directory: "%s"\n  pidfile: ""\n'
        '  use-syslog: no\n  do-daemonize: no\n  module-config: "iterator"\n  local-zone: "example." static\n'
        '  local-data: "www.meet.example. 300 IN A 8.8.4.10"\n'
        '  local-data: "www.meet.example. 300 IN AAAA 2001:4860::10"\nremote-control:\n  control-enable: no\n' % (port, tmp_path))
    binary = str(tmp_path / 'unbound')
    shutil.copy(shutil.which('unbound'), binary)
    server = subprocess.Popen([binary, '-c', str(tmp_path / 'u.conf')], stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        lines = look_up({'www.meet.example', 'none.example'}, port=port)
        assert match(['*.meet.example'], *parse_cache(lines)) == {'8.8.4.10', '2001:4860::10'}
    finally:
        server.terminate()
        server.wait()
