"""
SafeSearch per security policy. With unbound and dig a real Unbound answers
clients of different networks.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'bergfried'))
sys.path.insert(0, HERE)

from lib import safesearch  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402
from lib.compiler import compile_policy  # noqa: E402
from lib.config import load_policy  # noqa: E402
from test_compiler import render  # noqa: E402

UUID = 'aaaaaaaa-0000-0000-0000-00000000000%d'


def policy(number, network, level, more=''):
    return ('<policy uuid="%s"><enabled>1</enabled><sequence>%d</sequence><name>P%d</name><interfaces>lan</interfaces>'
            '<network>%s</network><safesearch>%s</safesearch>%s</policy>') % (UUID % number, number, number, network, level, more)


def config(*policies, general=''):
    return ('<opnsense><interfaces><lan><if>vtnet1</if><ipaddr>127.0.0.1</ipaddr><subnet>24</subnet></lan></interfaces><OPNsense>'
            '<Bergfried><general><enabled>1</enabled>%s</general><security>%s</security></Bergfried></OPNsense></opnsense>') % (
                general, ''.join(policies))


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv('BERGFRIED_SAFESEARCH_CONF', str(tmp_path / 'etc' / 'bergfried_safesearch.conf'))

    def go(xml):
        filename = render(tmp_path, xml)
        return compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver(
            load_policy(filename)['interfaces']))[0]
    return go


PUPILS = config(policy(1, '127.0.0.4', 'off'), policy(2, '127.0.0.0/29', 'strict'), policy(3, 'lan', 'moderate'))


def test_first_policy_decides(run, tmp_path):
    status = run(PUPILS)
    assert 'safesearch' in status['changed']
    text = (tmp_path / 'state' / 'safesearch.conf').read_text()
    views = [x.split()[1:] for x in text.splitlines() if 'access-control-view' in x]
    assert ['127.0.0.5/32', 'bergfried_strict'] in views and ['127.0.0.128/25', 'bergfried_moderate'] in views
    assert not any(x[0] == '127.0.0.4/32' for x in views)
    calls = []
    low = safesearch.space.low
    safesearch.space.low = lambda path: True
    try:
        # no restart of Unbound without space on the disk
        assert safesearch.activate(str(tmp_path / 'state'), lambda: calls.append(0), lambda: True) and calls == []
    finally:
        safesearch.space.low = low
    assert safesearch.activate(str(tmp_path / 'state'), lambda: calls.append(1), lambda: True) and calls == [1]
    assert (tmp_path / 'etc' / 'bergfried_safesearch.conf').read_text() == text
    assert 'safesearch' not in run(PUPILS)['changed']
    # switched off: an empty file for the restart, then none
    assert 'safesearch' in run(config())['changed']
    assert safesearch.activate(str(tmp_path / 'state'), lambda: calls.append(2), lambda: True)
    assert calls == [1, 2] and list((tmp_path / 'etc').iterdir()) == []
    assert 'safesearch' not in run(config())['changed']


def test_unbound_does_not_start(run, tmp_path):
    run(PUPILS)
    seen = []
    conf = tmp_path / 'etc' / 'bergfried_safesearch.conf'
    assert not safesearch.activate(str(tmp_path / 'state'), lambda: seen.append(conf.read_text()), lambda: False)
    assert seen[-1] == safesearch.EMPTY and not conf.exists()
    status = run(PUPILS)            # not tried again until something changes
    assert 'safesearch' not in status['changed'] and any('did not start' in x for x in status['security_notes'][UUID % 2])


def test_notes(run):
    status = run(config(policy(1, 'lan', 'strict', '<users>group:x</users>'), policy(2, 'lan', 'strict'),
                        general='<dns_forwarders>10.0.0.3</dns_forwarders>'))
    assert any('not for users' in x for x in status['security_notes'][UUID % 1])
    assert any('10.0.0.3' in x for x in status['security_notes'][UUID % 2])


@pytest.mark.skipif(not all(shutil.which(x) for x in ('unbound', 'dig')), reason='unbound or dig not installed')
def test_real_unbound(run, tmp_path):
    run(PUPILS)
    ports = []
    for _ in range(2):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            ports.append(sock.getsockname()[1])
    data = json.load(open(safesearch.DATA))
    names = {'www.google.de', 'www.youtube.com', 'bing.com', 'www.bing.com', 'strict.bing.com', 'duckduckgo.com',
             'external-content.duckduckgo.com', 'example.org'}
    targets = [x['target'] for x in data['search']] + [data['youtube']['strict'], data['youtube']['moderate']]
    addresses = {x: '10.0.0.%d' % i for i, x in enumerate(sorted(names | set(targets)), 1)}
    common = 'server:\n  interface: 127.0.0.1\n  port: %d\n  username: ""\n  chroot: ""\n  directory: "' + str(tmp_path) + \
        '"\n  pidfile: "' + str(tmp_path) + '/%s.pid"\n  do-daemonize: no\n  use-syslog: no\n  do-not-query-localhost: no\n'
    (tmp_path / 'up.conf').write_text(common % (ports[0], 'up') + '  local-zone: "." static\n' + ''.join(
        '  local-data: "%s. A %s"\n' % x for x in addresses.items()))
    # files before and after ours, as OPNsense includes them
    (tmp_path / 'z.conf').write_text('local-data: "late.lan. A 10.9.9.9"\n')
    (tmp_path / 'main.conf').write_text(
        common % (ports[1], 'main') + '  local-data: "printer.lan. A 10.8.8.8"\n  include: "%s"\n  include: "%s"\n'
        'forward-zone:\n  name: "."\n  forward-addr: 127.0.0.1@%d\n' % (
            tmp_path / 'state' / 'safesearch.conf', tmp_path / 'z.conf', ports[0]))
    # the AppArmor profile of Ubuntu only lets the installed path read /etc/unbound
    binary = shutil.copy(shutil.which('unbound'), tmp_path / 'unbound-test')
    logs = [open(tmp_path / (x + '.log'), 'w+') for x in ('up', 'main')]
    servers = [subprocess.Popen([str(binary), '-c', str(tmp_path / x)], stderr=log) for x, log in zip(('up.conf', 'main.conf'), logs)]

    def ask(client, name):
        return subprocess.run(['dig', '+short', '+time=2', '-b', client, '-p', str(ports[1]), '@127.0.0.1', name],
                              capture_output=True, text=True).stdout.split()
    try:
        for _ in range(40):
            if ask('127.0.0.4', 'example.org') == [addresses['example.org']]:
                break
            time.sleep(0.2)
        else:
            raise AssertionError((tmp_path / 'up.log').read_text() + (tmp_path / 'main.log').read_text())
        for client, filtered, youtube in (('127.0.0.4', False, None), ('127.0.0.5', True, 'restrict.youtube.com'),
                                          ('127.0.0.200', True, 'restrictmoderate.youtube.com')):
            assert ask(client, 'www.google.de')[-1] == addresses['forcesafesearch.google.com' if filtered else 'www.google.de']
            assert ask(client, 'www.bing.com')[-1] == addresses['strict.bing.com' if filtered else 'www.bing.com']
            assert ask(client, 'www.youtube.com')[-1] == addresses[youtube or 'www.youtube.com']
            assert ask(client, 'duckduckgo.com')[-1] == addresses['safe.duckduckgo.com' if filtered else 'duckduckgo.com']
            for name in ('external-content.duckduckgo.com', 'example.org'):
                assert ask(client, name) == [addresses[name]]
            # own names of the firewall work for everybody
            assert ask(client, 'printer.lan') == ['10.8.8.8'] and ask(client, 'late.lan') == ['10.9.9.9']
    finally:
        for server in servers:
            server.terminate()
            server.wait()
