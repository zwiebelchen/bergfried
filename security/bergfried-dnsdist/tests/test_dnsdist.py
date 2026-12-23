"""
Tests for os-bergfried-dnsdist: the templates decide from the encrypted DNS
settings and the DNS enforcement what dnsdist does. With dnsdist, unbound and
dig installed (CI) the rendered configuration is checked by dnsdist and the
HTTPS record filter runs end to end: dnsdist -> PROXY protocol -> Unbound.
The CI dnsdist (Ubuntu, 1.8) knows no DoQ/DoH3, those lines are left out
there; the FreeBSD build checks them (tools/build-dnsdist.sh).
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

ENCDNS = """<BergfriedEncDns><enabled>1</enabled><interfaces>lan</interfaces><certificate>abc</certificate>
<dot>1</dot><dot_port>853</dot_port><doh>1</doh><doh_port>4443</doh_port><doh_path>/dns-query</doh_path>
<doh3>1</doh3><doq>1</doq><doq_port>853</doq_port></BergfriedEncDns>"""
CORE = """<Bergfried><general><enabled>1</enabled></general><enforce><enabled>1</enabled><interfaces>lan</interfaces>
<redirect_dns>1</redirect_dns><strip_https>1</strip_https></enforce></Bergfried>"""


def config(encdns=ENCDNS, core=CORE):
    return '<opnsense><OPNsense>%s%s</OPNsense></opnsense>' % (encdns, core)


def render(name, xml=None):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES), trim_blocks=True,
                             extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    return env.get_template('OPNsense/BergfriedDnsdist/%s' % name).render(traverse(ET.fromstring(xml or config())))


def test_targets():
    targets = open(os.path.join(TEMPLATES, 'OPNsense', 'BergfriedDnsdist', '+TARGETS')).read().split()
    assert targets == ['dnsdist.conf:/usr/local/etc/dnsdist/dnsdist.conf', 'rc.conf.d:/etc/rc.conf.d/dnsdist',
                       'unbound.conf:/usr/local/etc/bergfried/dnsdist_unbound.conf']


def test_everything():
    conf = render('dnsdist.conf')
    for line in ('setLocal("127.0.0.1:5356")', 'useProxyProtocol=true', 'addLocal("127.0.0.1:5357")',
                 'addLocal("[::1]:5357")', 'addAction(QTypeRule(65), RCodeAction(DNSRCode.NOERROR))',
                 'addDOQLocal("127.0.0.1:5358", cert, key)', 'addDOQLocal("[::1]:5358", cert, key)',
                 'addDOH3Local("127.0.0.1:5359", cert, key)'):
        assert line in conf, line
    assert render('rc.conf.d').strip() == 'dnsdist_enable="YES"'
    unbound = render('unbound.conf')
    assert 'interface: 127.0.0.1@5354' in unbound and 'proxy-protocol-port: 5354' in unbound


def test_only_strip():
    conf = render('dnsdist.conf', config(encdns=ENCDNS.replace('<enabled>1</enabled>', '<enabled>0</enabled>')))
    assert 'addLocal("127.0.0.1:5357")' in conf and 'DOQ' not in conf and 'cert' not in conf


def test_only_quic():
    conf = render('dnsdist.conf', config(core=CORE.replace('<strip_https>1</strip_https>', '<strip_https>0</strip_https>')))
    assert 'addDOQLocal' in conf and '5357' not in conf
    conf = render('dnsdist.conf', config(core='', encdns=ENCDNS.replace('<doq>1</doq>', '<doq>0</doq>')))
    assert 'addDOH3Local' in conf and 'addDOQLocal' not in conf


def test_nothing_to_do():
    for xml in (config(encdns='', core=''),
                config(encdns=ENCDNS.replace('<doq>1</doq>', '<doq>0</doq>').replace('<doh3>1</doh3>', '<doh3>0</doh3>'),
                       core=CORE.replace('<redirect_dns>1</redirect_dns>', '<redirect_dns>0</redirect_dns>')),
                config(encdns='', core=CORE.replace('<general><enabled>1', '<general><enabled>0'))):
        assert render('rc.conf.d', xml).strip() == 'dnsdist_enable="NO"'
        assert 'newServer' not in render('dnsdist.conf', xml)
        assert 'interface' not in render('unbound.conf', xml)


def _port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@pytest.mark.skipif(not all(shutil.which(x) for x in ('dnsdist', 'unbound', 'dig')),
                    reason='dnsdist, unbound or dig not installed')
def test_https_record_filter(tmp_path):
    """ the ECH filter for real: HTTPS records empty, everything else answered by Unbound """
    d = tmp_path
    backend, console, strip = _port(), _port(), _port()
    xml = config(encdns='')
    conf = render('dnsdist.conf', xml).replace('127.0.0.1:5354', '127.0.0.1:%d' % backend) \
        .replace('127.0.0.1:5356', '127.0.0.1:%d' % console).replace(':5357', ':%d' % strip)
    # the test machine may have no IPv6
    conf = re.sub(r'addLocal\("\[(::1|fd62:6572:6766::1)\]:\d+"\)\n', '', conf)
    (d / 'dnsdist.conf').write_text(conf)
    unbound = render('unbound.conf', xml).replace('5354', str(backend))
    (d / 'proxy.conf').write_text(unbound)
    (d / 'unbound.conf').write_text(f"""server:
  username: ""
  chroot: ""
  directory: "{d}"
  pidfile: "{d}/unbound.pid"
  do-daemonize: no
  use-syslog: no
  logfile: "{d}/unbound.log"
  verbosity: 1
  log-queries: yes
  access-control: 127.0.0.0/8 allow
  local-zone: "test." static
  local-data: "shop.test. A 192.0.2.80"
  local-data: "shop.test. HTTPS 1 . alpn=h2"
include: "{d}/proxy.conf"
""")
    check = subprocess.run(['dnsdist', '--check-config', '-C', str(d / 'dnsdist.conf')], capture_output=True, text=True)
    assert check.returncode == 0, check.stdout + check.stderr
    # copies of the binaries: AppArmor profiles of Ubuntu only allow /etc/...
    for name in ('dnsdist', 'unbound'):
        shutil.copy(shutil.which(name), d / ('%s-test' % name))
    servers = [subprocess.Popen([str(d / 'unbound-test'), '-c', str(d / 'unbound.conf')]),
               subprocess.Popen([str(d / 'dnsdist-test'), '--supervised', '--disable-syslog', '-C', str(d / 'dnsdist.conf')],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    try:
        def dig(qtype):
            for _ in range(20):
                res = subprocess.run(['dig', '+time=2', '+tries=1', '-p', str(strip), '@127.0.0.1', 'shop.test', qtype],
                                     capture_output=True, text=True).stdout
                if 'status:' in res:
                    return res
                time.sleep(0.5)
            return res
        a = dig('A')
        assert 'status: NOERROR' in a and '192.0.2.80' in a, a
        https = dig('HTTPS')
        assert 'status: NOERROR' in https and 'ANSWER: 0' in https, https
        # Unbound saw the query of the client through the PROXY protocol, the HTTPS query never reached it
        log = (d / 'unbound.log').read_text()
        assert 'shop.test. A IN' in log and 'shop.test. HTTPS IN' not in log, log
    finally:
        for server in servers:
            server.terminate()
            server.wait(timeout=10)


@pytest.mark.skipif(not shutil.which('php'), reason='php not installed')
def test_unbound_opens_the_ports(tmp_path):
    """ with all interfaces Unbound ignores "interface" lines, only interface-automatic-ports counts """
    code = r"""namespace OPNsense\Core { class Config { static function getInstance() { return new self(); }
        function object() { return simplexml_load_string('<o><OPNsense><unboundplus><general><port>5353</port></general></unboundplus></OPNsense></o>'); } } }
        namespace { foreach (array_slice($argv, 2) as $x) { require_once $x; } bergfried_unbound_ports($argv[1]); }"""
    script = tmp_path / 'x.php'
    script.write_text('<?php\n' + code)
    plugins = [os.path.join(HERE, '..', '..', x, 'src/etc/inc/plugins.inc.d', x.replace('-', '_') + '.inc') for x in ('bergfried-dnsdist', 'bergfried-encdns')]
    folder = tmp_path / 'unbound'
    folder.mkdir()

    def ports():
        subprocess.run(['php', str(script), str(folder)] + plugins, check=True)
        return (folder / 'bergfried_ports.conf').read_text() if (folder / 'bergfried_ports.conf').exists() else ''
    assert ports() == ''
    (folder / 'bergfried_dnsdist.conf').write_text(render('unbound.conf'))
    assert 'interface-automatic-ports: "5353 5354"' in ports()
    (folder / 'bergfried_encdns.conf').write_text('server:\n  interface: 0.0.0.0@853\n  interface: ::0@853\n  interface: 0.0.0.0@4443\n')
    assert 'interface-automatic-ports: "5353 5354 853 4443"' in ports()
    for name in ('dnsdist', 'encdns'):
        (folder / ('bergfried_%s.conf' % name)).write_text('# not in use\n')
    assert ports() == ''


@pytest.mark.skipif(not shutil.which('php') or not shutil.which('openssl'), reason='php or openssl not installed')
def test_chain_without_root(tmp_path):
    def run(*command):
        subprocess.run(command, cwd=tmp_path, check=True, capture_output=True)
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'root.key', '-out', 'root.crt', '-subj', '/CN=root')
    for name, parent in (('mid', 'root'), ('leaf', 'mid')):
        run('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=' + name)
        run('openssl', 'x509', '-req', '-in', name + '.csr', '-CA', parent + '.crt', '-CAkey', parent + '.key', '-CAcreateserial', '-out', name + '.crt')
    for plugin, name in (('dnsdist', 'dnsdist_apply'), ('encdns', 'encdns_apply')):
        with open(os.path.join(HERE, '..', '..', 'bergfried-' + plugin, 'src/opnsense/scripts/bergfried', name + '.php')) as handle:
            function = re.search(r'^function certificate_chain.*?^}', handle.read(), re.S | re.M).group(0)
        (tmp_path / 'x.php').write_text('<?php\n' + function + "\necho certificate_chain(['crt' => file_get_contents('leaf.crt'), 'ca' => ['crt' => file_get_contents('mid.crt') . file_get_contents('root.crt')]]);"
                                        "echo '--'; echo certificate_chain(['crt' => file_get_contents('leaf.crt')]);")
        text = subprocess.run(['php', 'x.php'], cwd=tmp_path, capture_output=True, text=True, check=True).stdout
        leaf, mid, root = ((tmp_path / (x + '.crt')).read_text().strip() for x in ('leaf', 'mid', 'root'))
        assert text == leaf + '\n' + mid + '\n--' + leaf + '\n' and root not in text
