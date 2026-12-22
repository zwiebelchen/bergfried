"""
Tests for os-bergfried-tls. Needs the Bergfried core from the same
repository. With squid and openssl installed, a real Squid checks that the
Bergfried ACL extends the no-bump list of os-squid: a listed site is passed
through (spliced), any other site is decrypted (bumped).
"""
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

import jinja2
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
TLS = os.path.join(HERE, '..', 'src', 'opnsense')
BERGFRIED = os.path.join(HERE, '..', '..', 'bergfried', 'src', 'opnsense')
sys.path.insert(0, os.path.join(BERGFRIED, 'scripts', 'bergfried'))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'bergfried', 'tests'))
sys.path.insert(0, os.path.join(TLS, 'scripts', 'bergfried'))

from test_compiler import traverse  # noqa: E402
from lib.providers import Resolution  # noqa: E402
import tls  # noqa: E402

CONFIG = """
<opnsense>
<interfaces>
  <wan><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan>
  <lan><if>vtnet1</if><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<OPNsense>
  <proxy>
    <general><enabled>1</enabled></general>
    <forward>
      <interfaces>lan</interfaces><port>3128</port><sslbumpport>3129</sslbumpport>
      <sslbump>1</sslbump><sslurlonly>0</sslurlonly><transparentMode>1</transparentMode>
      <sslcertificate>abc123</sslcertificate>
      <icap><enable>1</enable><ResponseURL>icap://[::1]:1344/avscan</ResponseURL></icap>
    </forward>
  </proxy>
  <cicap><general><enabled>1</enabled></general><antivirus><enable_clamav>1</enable_clamav></antivirus></cicap>
  <clamav><general><enabled>1</enabled></general></clamav>
  <BergfriedTls>
    <enabled>1</enabled><legal_ack>1</legal_ack><interfaces>lan</interfaces>
    <sources></sources><exclude_sources>192.168.40.10,192.168.40.128/28</exclude_sources>
    <bypass_categories>bank</bypass_categories><bypass_pinned>1</bypass_pinned>
    <bypass_domains>example-health.de,*.intranet.example,sub.example-health.de</bypass_domains>
    <http>1</http><block_quic>1</block_quic><block_filetypes>executables,macros</block_filetypes>
  </BergfriedTls>
</OPNsense>
</opnsense>
"""


class FakeCategories:
    def __init__(self, path):
        self.path = path

    def resolve(self, key):
        if key != 'bank':
            return None
        return Resolution(domain_files=[{'path': self.path, 'wildcard': True, 'count': 2, 'name': 'category:bank'}])


def render(tmp_path, xml, template):
    data = traverse(ET.fromstring(xml))
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(TLS, 'service', 'templates')),
                             trim_blocks=True, extensions=['jinja2.ext.do', 'jinja2.ext.loopcontrols'])
    return env.get_template('OPNsense/BergfriedTls/%s' % template).render(data)


@pytest.fixture
def env(tmp_path, monkeypatch):
    settings = tmp_path / 'tls.json'
    monkeypatch.setattr(tls, 'STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setattr(tls, 'ACL_FILE', str(tmp_path / 'bergfried_nobump.acl'))
    monkeypatch.setattr(tls, 'DATA_DIR', os.path.join(TLS, 'data', 'bergfried', 'tls'))
    monkeypatch.setattr(tls, 'SQUID_DIR', str(tmp_path / 'squid'))
    bank = tmp_path / 'bank.txt'
    bank.write_text('mybank.de\nonline.mybank.de\nsparkasse.de\n')

    def run(xml=CONFIG):
        settings.write_text(render(tmp_path, xml, 'tls.json'))
        loaded = tls.load_settings(str(settings))
        return tls.apply(loaded, providers={'category': FakeCategories(str(bank))})
    return run, tmp_path


def test_active(env):
    run, tmp_path = env
    status = run()
    assert status['active'] and status['problems'] == []
    assert status['notes'] == []
    entries = (tmp_path / 'state' / 'tls_src.txt').read_text().split()
    assert entries == ['192.168.40.0/24', '!192.168.40.10/32', '!192.168.40.128/28']
    rules = json.loads((tmp_path / 'state' / 'tls_rules.json').read_text())
    assert rules['interfaces'] == ['lan'] and rules['https_port'] == '3129' and rules['http_port'] == '3128'
    assert rules['table'] == 'bergfried_tls_src' and rules['block_quic'] and rules['http']
    acl = (tmp_path / 'bergfried_nobump.acl').read_text().split('\n')
    for entry in ('.apple.com', '.whatsapp.net', '.mybank.de', '.sparkasse.de', '.example-health.de',
                  '.intranet.example'):
        assert entry in acl, entry
    # covered by a parent domain
    assert '.online.mybank.de' not in acl and '.sub.example-health.de' not in acl
    assert '.itunes.apple.com' not in acl
    assert status['acl_changed'] and status['rules_changed']
    status = run()
    assert not status['acl_changed'] and not status['rules_changed']


def test_proxy_not_ready(env):
    run, tmp_path = env
    xml = CONFIG.replace('<sslbump>1</sslbump>', '<sslbump>0</sslbump>') \
        .replace('<transparentMode>1</transparentMode>', '<transparentMode>0</transparentMode>') \
        .replace('<interfaces>lan</interfaces><port>', '<interfaces>wan</interfaces><port>')
    status = run(xml)
    assert not status['active']
    assert any('SSL inspection' in x for x in status['problems'])
    assert any('Transparent' in x for x in status['problems'])
    assert any('does not listen on lan' in x for x in status['notes'])
    assert json.loads((tmp_path / 'state' / 'tls_rules.json').read_text())['interfaces'] == []


def test_squid_missing_and_legal(env):
    run, tmp_path = env
    start = CONFIG.index('<proxy>')
    xml = CONFIG[:start] + CONFIG[CONFIG.index('</proxy>') + len('</proxy>'):]
    xml = xml.replace('<legal_ack>1</legal_ack>', '<legal_ack>0</legal_ack>')
    status = run(xml)
    assert not status['active']
    assert any('os-squid' in x for x in status['problems'])
    assert any('legal' in x for x in status['problems'])


def test_disabled(env):
    run, tmp_path = env
    status = run(CONFIG.replace('<BergfriedTls>\n    <enabled>1</enabled>', '<BergfriedTls>\n    <enabled>0</enabled>'))
    assert not status['active'] and status['problems'] == []
    assert (tmp_path / 'bergfried_nobump.acl').read_text().count('\n') == 1


def test_squid_include(tmp_path):
    assert 'acl bump_nobumpsites ssl::server_name "/usr/local/etc/squid/bergfried_nobump.acl"' in \
        render(tmp_path, CONFIG, 'squid.conf')
    assert 'acl ' not in render(tmp_path, CONFIG.replace('<enabled>1</enabled><legal_ack>', '<enabled>0</enabled><legal_ack>'),
                                'squid.conf')


def _free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _certgen():
    for path in ('/usr/lib/squid/security_file_certgen', '/usr/local/libexec/squid/security_file_certgen',
                 '/usr/libexec/squid/security_file_certgen'):
        if os.path.isfile(path):
            return path
    return None


@pytest.mark.skipif(not shutil.which('squid') or not shutil.which('openssl') or not shutil.which('curl')
                    or not _certgen(), reason='squid with SSL bump, openssl or curl missing')
def test_squid_splices_listed_sites(tmp_path):
    """ same order as os-squid: ssl_bump rules, the Bergfried include (pre-auth), then http_access """
    # Squid started as root switches to its own user, which needs access
    d = pathlib.Path(tempfile.mkdtemp(prefix='bergfried-squid-'))
    run = lambda *args: subprocess.run(args, check=True, capture_output=True)  # noqa: E731
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(d / 'ca.key'), '-out',
        str(d / 'ca.crt'), '-days', '2', '-subj', '/CN=Bergfried Test CA', '-addext',
        'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    (d / 'ca.pem').write_text((d / 'ca.key').read_text() + (d / 'ca.crt').read_text())
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(d / 'srv.key'), '-out',
        str(d / 'srv.crt'), '-days', '2', '-subj', '/CN=origin', '-addext',
        'subjectAltName=DNS:bank.example,DNS:news.example')
    (d / 'hosts').write_text('127.0.0.1 bank.example news.example\n')
    (d / 'own.acl').write_text('# os-squid list\n')
    (d / 'bergfried.acl').write_text('# Bergfried\n.bank.example\n')
    (d / 'src.acl').write_text('127.0.0.0/8\n')
    regex, mimes = tls.file_type_lists({'block_filetypes': ['executables']})
    (d / 'filetypes.acl').write_text('\n'.join(regex) + '\n')
    (d / 'mimetypes.acl').write_text('\n'.join(mimes) + '\n')
    (d / 'include.conf').write_text(render(tmp_path, CONFIG, 'squid.conf')
                                    .replace('/usr/local/etc/squid/bergfried_nobump.acl', str(d / 'bergfried.acl'))
                                    .replace('/usr/local/etc/squid/bergfried_src.acl', str(d / 'src.acl'))
                                    .replace('/usr/local/etc/squid/bergfried_filetypes.acl', str(d / 'filetypes.acl'))
                                    .replace('/usr/local/etc/squid/bergfried_mimetypes.acl', str(d / 'mimetypes.acl')))
    proxy_port, origin_port = _free_port(), _free_port()
    certgen = _certgen()
    run(certgen, '-c', '-s', str(d / 'ssl_db'), '-M', '4MB')
    (d / 'squid.conf').write_text(f"""
http_port 127.0.0.1:{proxy_port} ssl-bump cert={d}/ca.pem generate-host-certificates=on dynamic_cert_mem_cache_size=4MB
sslcrtd_program {certgen} -s {d}/ssl_db -M 4MB
sslcrtd_children 1 startup=1
acl bump_step1 at_step SslBump1
acl bump_step2 at_step SslBump2
acl bump_step3 at_step SslBump3
acl bump_nobumpsites ssl::server_name "{d}/own.acl"
ssl_bump peek bump_step1 all
ssl_bump peek bump_step2 bump_nobumpsites
ssl_bump splice bump_step3 bump_nobumpsites
ssl_bump stare bump_step2
ssl_bump bump bump_step3
sslproxy_cert_error allow all
tls_outgoing_options flags=DONT_VERIFY_PEER
include {d}/include.conf
http_access allow localhost
http_access deny all
hosts_file {d}/hosts
pid_filename {d}/squid.pid
cache_log {d}/cache.log
access_log none
cache deny all
pinger_enable off
coredump_dir {d}
""")
    for root, dirs, files in os.walk(d):
        for name in dirs + files:
            os.chmod(os.path.join(root, name), 0o777)
    os.chmod(d, 0o777)
    parse = subprocess.run(['squid', '-k', 'parse', '-f', str(d / 'squid.conf')], capture_output=True, text=True)
    assert parse.returncode == 0, parse.stderr
    origin = subprocess.Popen(['openssl', 's_server', '-accept', str(origin_port), '-cert', str(d / 'srv.crt'),
                               '-key', str(d / 'srv.key'), '-www', '-quiet'],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    squid = subprocess.Popen(['squid', '-N', '-f', str(d / 'squid.conf')],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        issuers = {}
        for host in ('bank.example', 'news.example'):
            for _ in range(30):
                out = subprocess.run(['curl', '-s', '-k', '-v', '--max-time', '5', '-x',
                                      'http://127.0.0.1:%d' % proxy_port, 'https://%s:%d/' % (host, origin_port),
                                      '-o', '/dev/null'], capture_output=True, text=True).stderr
                issuer = [x for x in out.splitlines() if 'issuer:' in x]
                if issuer:
                    issuers[host] = issuer[0]
                    break
                time.sleep(0.5)
        log = (d / 'cache.log').read_text() if (d / 'cache.log').exists() else ''
        assert 'CN=origin' in issuers.get('bank.example', ''), (issuers, log[-2000:])   # passed through
        assert 'Bergfried Test CA' in issuers.get('news.example', ''), issuers   # decrypted
        # decrypted: a program download is refused, a normal page is not
        codes = {}
        for path in ('/setup.exe', '/index.html'):
            codes[path] = subprocess.run(['curl', '-s', '-k', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '5',
                                          '-x', 'http://127.0.0.1:%d' % proxy_port,
                                          'https://news.example:%d%s' % (origin_port, path)],
                                         capture_output=True, text=True).stdout
        assert codes == {'/setup.exe': '403', '/index.html': '200'}, codes
    finally:
        squid.terminate()
        origin.terminate()
        try:
            squid.wait(timeout=20)
        except subprocess.TimeoutExpired:
            squid.kill()
        origin.wait(timeout=5)
        shutil.rmtree(d, ignore_errors=True)


def test_file_types_and_malware_scan(env):
    run, tmp_path = env
    status = run()
    assert status['malware_scan'] and status['blocked_types'] > 20
    regex = (tmp_path / 'squid' / 'bergfried_filetypes.acl').read_text().split()
    import re
    assert any(re.search(x, '/download/setup.exe?id=1') for x in regex)
    assert any(re.search(x, '/Rechnung.docm') for x in regex)
    assert not any(re.search(x, '/index.html') for x in regex)
    assert (tmp_path / 'squid' / 'bergfried_src.acl').read_text().split() == ['192.168.40.0/24']
    assert '^application/x-msdownload$' in (tmp_path / 'squid' / 'bergfried_mimetypes.acl').read_text().split()
    include = render(tmp_path, CONFIG, 'squid.conf')
    assert 'http_access deny bergfried_tls_src bergfried_filetypes' in include
    # without c-icap: hints instead
    start = CONFIG.index('<cicap>')
    xml = CONFIG[:start] + CONFIG[CONFIG.index('</clamav>') + len('</clamav>'):]
    status = run(xml)
    assert not status['malware_scan'] and any('os-c-icap' in x for x in status['notes'])
