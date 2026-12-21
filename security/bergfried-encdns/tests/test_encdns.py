"""
Tests for the encrypted DNS templates. When dnsdist is installed (CI) the
rendered configuration is checked with "dnsdist --check-config"; versions
before 1.9 know no DoQ/DoH3, those are switched off for the check.
"""
import os
import shutil
import subprocess
import sys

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
<doh3>1</doh3><doq>1</doq><doq_port>853</doq_port><acl>10.0.0.0/8,fd00::/8</acl><backend_port>5354</backend_port>
</BergfriedEncDns></OPNsense></opnsense>"""


def render(name, xml=CONFIG):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES), trim_blocks=True,
                             extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    return env.get_template('OPNsense/BergfriedEncDns/%s' % name).render(traverse(ET.fromstring(xml)))


def test_targets():
    targets = open(os.path.join(TEMPLATES, 'OPNsense', 'BergfriedEncDns', '+TARGETS')).read()
    assert 'unbound.conf:/usr/local/etc/unbound.opnsense.d/bergfried_encdns.conf' in targets


def test_dnsdist_conf():
    conf = render('dnsdist.conf')
    assert 'setLocal("127.0.0.1:5356")' in conf
    assert 'newServer({address="127.0.0.1:5354", name="unbound", useProxyProtocol=true, healthCheckMode="up"})' in conf
    assert 'setACL({"127.0.0.0/8", "::1/128", "10.0.0.0/8", "fd00::/8"})' in conf
    for line in ['addTLSLocal("0.0.0.0:853"', 'addTLSLocal("[::]:853"', 'addDOHLocal("0.0.0.0:4443", cert, key, "/dns-query"',
                 'addDOH3Local("[::]:4443"', 'addDOQLocal("0.0.0.0:853"']:
        assert line in conf, line


def test_unbound_include_and_disable():
    conf = render('unbound.conf')
    assert 'interface: 127.0.0.1@5354' in conf and 'proxy-protocol-port: 5354' in conf
    disabled = CONFIG.replace('<enabled>1</enabled>', '<enabled>0</enabled>')
    assert 'interface:' not in render('unbound.conf', disabled)
    assert 'addTLSLocal' not in render('dnsdist.conf', disabled)
    assert render('rc.conf.d', disabled).strip() == 'dnsdist_enable="NO"'
    assert render('rc.conf.d').strip() == 'dnsdist_enable="YES"'


def test_dnsdist_check_config(tmp_path):
    if shutil.which('dnsdist') is None or shutil.which('openssl') is None:
        pytest.skip('dnsdist not installed')
    version = subprocess.run(['dnsdist', '--version'], capture_output=True, text=True).stdout
    xml = CONFIG
    if 'dns-over-quic' not in version:
        xml = xml.replace('<doq>1</doq>', '<doq>0</doq>')
    if 'dns-over-http3' not in version:
        xml = xml.replace('<doh3>1</doh3>', '<doh3>0</doh3>')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=fw.test',
                    '-keyout', str(tmp_path / 'k.pem'), '-out', str(tmp_path / 'c.pem')], check=True, capture_output=True)
    conf = render('dnsdist.conf', xml).replace('/usr/local/etc/dnsdist/bergfried.crt', str(tmp_path / 'c.pem')) \
        .replace('/usr/local/etc/dnsdist/bergfried.key', str(tmp_path / 'k.pem'))
    (tmp_path / 'dnsdist.conf').write_text(conf)
    result = subprocess.run(['dnsdist', '--check-config', '-C', str(tmp_path / 'dnsdist.conf')],
                            capture_output=True, text=True)
    assert result.returncode == 0 and 'OK' in result.stdout, result.stdout + result.stderr
