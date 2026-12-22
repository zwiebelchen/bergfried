"""
Tests for encrypted DNS: the rendered Unbound options, and with unbound,
openssl and dig installed (CI) a real Unbound that answers plain DNS, DNS
over TLS and DNS over HTTPS with exactly these options.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import time

import jinja2
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES = os.path.join(HERE, '..', 'src', 'opnsense', 'service', 'templates')
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))
from test_compiler import traverse  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402

CONFIG = """<opnsense><OPNsense><BergfriedEncDns>
<enabled>1</enabled><interfaces>lan</interfaces><certificate>abc</certificate>
<dot>1</dot><dot_port>853</dot_port><doh>1</doh><doh_port>4443</doh_port><doh_path>/dns-query</doh_path>
<acl>10.0.0.0/8,fd00::/8</acl>
</BergfriedEncDns></OPNsense></opnsense>"""


def render(xml=CONFIG):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES), trim_blocks=True,
                             extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    return env.get_template('OPNsense/BergfriedEncDns/unbound.conf').render(traverse(ET.fromstring(xml)))


def test_targets():
    targets = open(os.path.join(TEMPLATES, 'OPNsense', 'BergfriedEncDns', '+TARGETS')).read()
    # staged: encdns_apply.php copies it to unbound.opnsense.d only while enabled
    assert targets.strip() == 'unbound.conf:/usr/local/etc/bergfried/encdns_unbound.conf'


def test_unbound_options():
    conf = render()
    for line in ('interface: 0.0.0.0@853', 'interface: ::0@853', 'tls-port: 853', 'interface: 0.0.0.0@4443',
                 'https-port: 4443', 'http-endpoint: "/dns-query"',
                 'tls-service-key: "/var/unbound/bergfried_encdns.key"',
                 'tls-service-pem: "/var/unbound/bergfried_encdns.crt"',
                 'access-control: 10.0.0.0/8 allow', 'access-control: fd00::/8 allow'):
        assert line in conf, line
    assert 'interface:' not in render(CONFIG.replace('<enabled>1</enabled>', '<enabled>0</enabled>'))
    only_dot = render(CONFIG.replace('<doh>1</doh>', '<doh>0</doh>'))
    assert 'tls-port: 853' in only_dot and 'https-port' not in only_dot
    none = render(CONFIG.replace('<doh>1</doh>', '<doh>0</doh>').replace('<dot>1</dot>', '<dot>0</dot>'))
    assert 'server:' not in none


def _port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@pytest.mark.skipif(not all(shutil.which(x) for x in ('unbound', 'openssl', 'dig')),
                    reason='unbound, openssl or dig not installed')
def test_real_unbound(tmp_path):
    d = tmp_path
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(d / 'key.pem'),
                    '-out', str(d / 'crt.pem'), '-days', '2', '-subj', '/CN=dns.test'],
                   check=True, capture_output=True)
    plain, dot, doh = _port(), _port(), _port()
    xml = CONFIG.replace('<dot_port>853</dot_port>', '<dot_port>%d</dot_port>' % dot) \
        .replace('<doh_port>4443</doh_port>', '<doh_port>%d</doh_port>' % doh)
    # the test machine may have no IPv6: listen on 127.0.0.1 instead of all addresses
    include = render(xml).replace('/var/unbound/bergfried_encdns.key', str(d / 'key.pem')) \
        .replace('/var/unbound/bergfried_encdns.crt', str(d / 'crt.pem'))
    include = re.sub(r'interface: ::0@\d+\n', '', include).replace('interface: 0.0.0.0@', 'interface: 127.0.0.1@')
    (d / 'encdns.conf').write_text(include)
    (d / 'unbound.conf').write_text(f"""server:
  interface: 127.0.0.1@{plain}
  username: ""
  chroot: ""
  directory: "{d}"
  pidfile: "{d}/unbound.pid"
  do-daemonize: no
  use-syslog: no
  logfile: "{d}/unbound.log"
  access-control: 127.0.0.0/8 allow
  local-zone: "test." static
  local-data: "hello.test. A 192.0.2.55"
include: "{d}/encdns.conf"
""")
    check = subprocess.run(['unbound-checkconf', str(d / 'unbound.conf')], capture_output=True, text=True)
    assert check.returncode == 0, check.stdout + check.stderr
    # a copy of the binary: Ubuntu's AppArmor profile for /usr/sbin/unbound only allows /etc/unbound
    binary = d / 'unbound-test'
    shutil.copy(shutil.which('unbound'), binary)
    server = subprocess.Popen([str(binary), '-c', str(d / 'unbound.conf')])
    try:
        answers = {}
        for name, args in (('plain', ['-p', str(plain)]), ('dot', ['+tls', '-p', str(dot)]),
                           ('doh', ['+https=/dns-query', '-p', str(doh)])):
            for _ in range(20):
                out = subprocess.run(['dig', '+short', '+time=2', '+tries=1', '@127.0.0.1'] + args + ['hello.test'],
                                     capture_output=True, text=True).stdout.strip()
                if out:
                    answers[name] = out
                    break
                time.sleep(0.5)
        assert answers == {'plain': '192.0.2.55', 'dot': '192.0.2.55', 'doh': '192.0.2.55'}, \
            (answers, (d / 'unbound.log').read_text() if (d / 'unbound.log').exists() else '')
    finally:
        server.terminate()
        server.wait(timeout=10)
