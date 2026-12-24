"""
Tests for os-bergfried-tls. Needs the Bergfried core from the same
repository. With squid and openssl installed, a real Squid checks that the
Bergfried ACL extends the no-bump list of os-squid: a listed site is passed
through (spliced), any other site is decrypted (bumped).
"""
import base64
import re
import http.server
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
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
    assert not status['proxy_ready']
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


ACCOUNTS = ('<ms_tenants>example.com,partner.onmicrosoft.com</ms_tenants><ms_context>01234567-89ab-cdef-0123-456789abcdef</ms_context>'
            '<ms_private>1</ms_private><google_domains>example.com</google_domains>')
RESTRICTED = CONFIG.replace('<http>1</http>', ACCOUNTS + '<http>1</http>')


def test_accounts_of_others(env):
    """ the sign-in pages have to be decrypted, only then """
    run, tmp_path = env
    acl = lambda: (tmp_path / 'bergfried_nobump.acl').read_text().split()  # noqa: E731
    run()
    assert '.login.microsoftonline.com' in acl() and '.login.live.com' in acl()
    status = run(RESTRICTED)
    assert not [x for x in acl() if x in ('.login.microsoftonline.com', '.login.live.com', '.microsoftonline.com')]
    assert '.device.login.microsoftonline.com' in acl() and '.enterpriseregistration.windows.net' in acl()
    assert not [x for x in status['notes'] if 'organisations' in x]
    # without the own directory ID nothing is sent, so nothing has to be decrypted
    run(RESTRICTED.replace('01234567-89ab-cdef-0123-456789abcdef', ''))
    assert '.login.microsoftonline.com' in acl() and '.login.live.com' not in acl()
    status = run(RESTRICTED.replace('example-health.de,', 'google.com,example-health.de,', 1))
    assert [x for x in status['notes'] if 'accounts.google.com is never decrypted because of the exception google.com' in x]


def test_exceptions_for_single_devices(tmp_path):
    import tls_exceptions
    wanted = tls_exceptions.parse('www.google.com=user:lars,mail.example=user:lars,www.google.com=192.168.1.20,evil=x,a.b=user:,www.x.de=$(id)')
    assert wanted == {'user:lars': {'www.google.com', 'mail.example'}, '192.168.1.20/32': {'www.google.com'}}
    assert tls_exceptions.parse('a.example=group:Domain Users') == {'group:Domain Users': {'a.example'}}
    pfctl, log = tmp_path / 'pfctl', tmp_path / 'pf.log'
    pfctl.write_text('#!/bin/sh\necho "$@" >> %s\n' % log)
    pfctl.chmod(0o755)
    people = {'user:lars': {'10.10.12.2/32'}}

    def make(now=1e9, wanted=wanted):
        return tls_exceptions.Exceptions(wanted, str(tmp_path), lambda x: (set().union(*[people.get(y, set()) for y in x]), []), str(pfctl), now)

    def tables(who, item):
        return [set((tmp_path / (x + '.txt')).read_text().split()) for x in item.tables(who)]
    item = make()
    # the rules change once, afterwards only tables
    assert item.prepare() and not item.prepare()
    cache = ['www.google.com. 300 IN A 142.250.1.1', 'www.google.com. 300 IN AAAA 2a00:1450::5', 'mail.google.com. 300 IN A 142.250.1.9', 'mail.example. 60 IN CNAME cdn.example.net.', 'cdn.example.net. 60 IN A 9.9.9.1']
    item.update(cache)
    assert tables('user:lars', item) == [{'10.10.12.2/32'}, {'142.250.1.1', '2a00:1450::5', '9.9.9.1'}]
    assert tables('192.168.1.20/32', item) == [{'192.168.1.20/32'}, {'142.250.1.1', '2a00:1450::5'}]
    assert len(log.read_text().splitlines()) == 4 and all('-T replace -f' in x for x in log.read_text().splitlines())
    # somebody else has the address of the VPN now. A server nobody asked the DNS for: known since the program refused the certificate
    people['user:lars'] = {'10.10.12.3/32'}
    make(1e9 + 60).update([], [('10.10.12.3', 'www.google.com', '142.250.7.7'), ('10.10.12.9', 'www.google.com', '142.250.8.8'), ('10.10.12.3', 'www.other.com', '142.250.9.9'), ('10.10.12.3', 'www.google.com', '10.0.0.1')])
    assert tables('user:lars', item) == [{'10.10.12.3/32'}, {'142.250.1.1', '2a00:1450::5', '9.9.9.1', '142.250.7.7'}]
    # old addresses go, logged off means no exception
    people.clear()
    make(1e9 + 4 * 86400).update(cache[:1])
    assert tables('user:lars', item) == [set(), {'142.250.1.1'}]
    # answers without the cache, for example a name that is set on this firewall
    make(1e9 + 4 * 86400).update([], resolved={'mail.example': {'9.9.9.7', '192.168.1.9'}, 'www.other.com': {'9.9.9.8'}})
    assert tables('user:lars', item) == [set(), {'142.250.1.1', '9.9.9.7'}]
    assert make(wanted={}).prepare() and not list(tmp_path.glob('bergfried_tls_*'))


def hello(numbers, name='news.example', split=False):
    """ the first message of a client that ends with TLS 1.2, so the certificate of the answer can be read """
    import struct
    known = {0: struct.pack('>HBH', len(name) + 3, 0, len(name)) + name.encode(), 5: b'\1\0\0\0\0', 27: b'\2\0\2', 10: b'\0\4\0\x17\0\x1d', 11: b'\1\0', 13: b'\0\6\4\1\x08\4\4\3', 28: b'\x40\1', 34: b'\0\2\4\3',
             0xff01: b'\0'}
    body = b''.join(struct.pack('>HH', x, len(known.get(x, b''))) + known.get(x, b'') for x in numbers)
    message = b'\3\3' + os.urandom(32) + b'\0' + b'\0\4\xc0\x2f\xc0\x30' + b'\1\0' + struct.pack('>H', len(body)) + body
    message = b'\1' + struct.pack('>I', len(message))[1:] + message
    parts = [message[:50], message[50:]] if split else [message]
    return b''.join(b'\x16\3\1' + struct.pack('>H', len(x)) + x for x in parts)


COMMON = [0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 0x44cd, 0xff01]
# December 2026, a telephone with Android: the extensions behind the fingerprints (JA4)
SEEN = {'cb7bf5808d99 Chrome': (COMMON + [0xca34, 0xfe0d], True), 'e2d80978ab2e Chrome, again': (COMMON + [0xca34, 0xfe0d, 41], True),
        'eac8ad812b09 Google app': (COMMON, False), '439c4f1f7011 Google app, again': (COMMON + [41], False),
        '806a8c22fdea Play Store': (COMMON + [0xfe0d], False), 'a87ad97598a9 Play Store, again': (COMMON + [0xfe0d, 41], False),
        'Firefox': ([0, 23, 0xff01, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 27, 0xfe0d], True), 'curl': ([0, 11, 10, 35, 22, 23, 13, 43, 45, 51], False)}


def test_browsers_and_apps(tmp_path):
    import tls_browsers
    for name, (numbers, browser) in SEEN.items():
        for split in (False, True):
            assert tls_browsers.is_browser(hello(numbers, split=split)) == browser, name
    whole = hello(SEEN['cb7bf5808d99 Chrome'][0])
    for bad in (b'', b'GET / HTTP/1.1', b'\x16', whole[:30], whole[:60], b'\x16\3\1\0\5\1\xff\xff\xff\0', os.urandom(500)):
        assert tls_browsers.is_browser(bad) is False
    clients, counts = tmp_path / 'clients', tmp_path / 'counts'
    helper = tls_browsers.Helper(str(clients), str(counts))
    app = base64.b64encode(hello(COMMON)).decode()
    # nobody chosen: everything as before. The file changes when somebody logs on
    assert helper.decrypt('10.10.12.2', app)
    clients.write_text('10.10.12.2/32\nfd00::/64\n')
    assert not helper.decrypt('10.10.12.2', app) and helper.decrypt('10.10.12.3', app) and not helper.decrypt('fd00::5', app)
    assert helper.decrypt('10.10.12.2', base64.b64encode(whole).decode())
    assert not helper.decrypt('10.10.12.2', '-') and not helper.decrypt('10.10.12.2', '')
    helper.saved = 0
    helper.count('10.10.12.2', True)
    assert list(json.loads(counts.read_text()).values()) == [{'10.10.12.2': [2, 3], 'fd00::5': [0, 1]}]
    # what comes right after it is written a little later, also when nothing else comes
    helper.count('10.10.12.2', False)
    assert list(json.loads(counts.read_text()).values())[0]['10.10.12.2'] == [2, 3]
    helper.save()
    assert list(json.loads(counts.read_text()).values())[0]['10.10.12.2'] == [2, 4]


def test_only_browsers_for_some(env, monkeypatch):
    run, tmp_path = env
    acl = tmp_path / 'squid' / 'bergfried_browsers.acl'
    chosen = CONFIG.replace('<http>1</http>', '<browsers_only>192.168.7.9,10.10.12.0/24</browsers_only><http>1</http>')
    # nothing chosen: Squid starts with its own configuration
    assert not run()['restart'] and acl.read_text() == ''
    assert 'squid_conf' not in render(tmp_path, CONFIG, 'rc.conf.d') and '\nssl_bump' not in render(tmp_path, CONFIG, 'main.conf')
    started = ['']
    monkeypatch.setattr(tls.subprocess, 'run', lambda *a, **b: types.SimpleNamespace(stdout='COMMAND\n' + started[0]))
    assert not run(chosen)['restart'] and acl.read_text() == '10.10.12.0/24\n192.168.7.9/32\n' and acl.stat().st_mode & 0o777 == 0o644
    started[0] = '/usr/local/sbin/squid -f /usr/local/etc/squid/squid.conf\n(squid-1) --kid squid-1 -f /usr/local/etc/squid/squid.conf\n'
    assert run(chosen)['restart'] and not run()['restart']
    started[0] = '/usr/local/sbin/squid -f %s/bergfried-squid.conf\n' % (tmp_path / 'squid')
    assert not run(chosen)['restart']
    assert 'squid_conf="/usr/local/etc/squid/bergfried-squid.conf"' in render(tmp_path, chosen, 'rc.conf.d')
    # users and devices, resolved once a minute
    tls.fill_browsers(['user:lars', '1.2.3.4', 'nonsense'], lambda x: ({'10.10.12.2/32'}, []))
    assert acl.read_text() == '1.2.3.4/32\n10.10.12.2/32\n'
    # a browser that is not recognised any more has to be noticed
    monkeypatch.setattr(tls, 'BROWSERS_SEEN', str(tmp_path / 'seen.json'))
    monkeypatch.setattr(tls, 'people', lambda: ({'10.10.12.2': {'user': 'lars'}}, {}))
    run(chosen)
    today = int(time.time() // 86400)
    (tmp_path / 'seen.json').write_text(json.dumps({today: {'10.10.12.2': [0, 400], '10.10.12.3': [5, 400]}, today - 5: {'10.10.12.4': [0, 900]}}))
    status = tls.current_status()
    assert status['browsers'] == [{'label': '10.10.12.3', 'browser': 5, 'other': 400}, {'label': 'lars', 'browser': 0, 'other': 400}]
    assert [x for x in status['notes'] if 'only browsers' in x and 'lars' in x] and not [x for x in status['notes'] if '10.10.12.3' in x]


def test_refused_certificates(env, monkeypatch):
    run, tmp_path = env
    log = tmp_path / 'refused.log'
    monkeypatch.setattr(tls, 'REFUSED_LOG', str(log))
    assert tls.refused() == []
    run()
    monkeypatch.setattr(tls, 'people', lambda: ({'10.10.12.2': {'user': 'lars'}}, {'10.10.12.3': {'mac': 'aa:00:00:00:00:03', 'name': 'tablet'}}))
    now = int(time.time())
    unsure, sure = 'ERR_SECURE_ACCEPT_FAIL SQUID_TLS_ERR_ACCEPT+TLS_IO_ERR=5', 'ERR_SECURE_ACCEPT_FAIL SQUID_TLS_ERR_ACCEPT+TLS_LIB_ERR=A000416+TLS_IO_ERR=1'
    log.write_bytes(b'\0' * 50 + ('%d 10.10.12.2 gql-fed.reddit.com 1.2.3.4 %s\n%d 10.10.12.3 gql-fed.reddit.com 1.2.3.4 %s\n%d 10.10.12.2 - 5.6.7.8 %s\n'
                                   '%d 10.10.12.2 app.mybank.de 1.1.1.1 %s\n%d 10.10.12.2 <script> 1.1.1.1:443 x\nhalf a line' % (
                                       now - 60, unsure, now - 30, sure, now - 40, unsure, now, sure, now)).encode())
    rows = tls.refused()
    # what is not decrypted anyway needs no attention any more
    assert rows == [{'host': 'gql-fed.reddit.com', 'count': 2, 'clients': ['10.10.12.2', '10.10.12.3'], 'last': now - 30, 'sure': True,
                     'who': [{'value': 'user:lars', 'label': 'lars'}, {'value': 'device:aa:00:00:00:00:03', 'label': 'tablet'}]},
                    {'host': '5.6.7.8', 'count': 1, 'clients': ['10.10.12.2'], 'last': now - 40, 'sure': False, 'who': [{'value': 'user:lars', 'label': 'lars'}]}]
    assert log.read_bytes() == b'' and tls.refused() == rows
    run(CONFIG.replace('example-health.de,', 'gql-fed.reddit.com,example-health.de,', 1))
    assert [x['host'] for x in tls.refused()] == ['5.6.7.8']
    assert tls.collect_refused(now + 8 * 86400) == []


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
    (d / 'hosts').write_text('127.0.0.1 bank.example news.example login.microsoftonline.com login.live.com drive.google.com\n')
    (d / 'own.acl').write_text('# os-squid list\n')
    (d / 'bergfried.acl').write_text('# Bergfried\n.bank.example\n')
    (d / 'src.acl').write_text('127.0.0.0/8\n')
    regex, mimes = tls.file_type_lists({'block_filetypes': ['executables']})
    (d / 'filetypes.acl').write_text('\n'.join(regex) + '\n')
    (d / 'mimetypes.acl').write_text('\n'.join(mimes) + '\n')
    rendered = render(tmp_path, RESTRICTED, 'squid.conf')
    # the target of redirected IPv6, see bergfried_loopback6(); this computer may have no IPv6
    assert 'http_port [fd62:6572:6766::1]:3128 intercept ssl-bump' in rendered and 'https_port [fd62:6572:6766::1]:3129 intercept ssl-bump' in rendered
    (d / 'include.conf').write_text(re.sub(r'(?m)^https?_port .*\n', '', rendered)
                                    .replace('/usr/local/etc/squid/bergfried_nobump.acl', str(d / 'bergfried.acl'))
                                    .replace('/var/log/squid/bergfried_refused.log', str(d / 'refused.log'))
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
    # "decrypt only browsers": our rules in front of the unchanged file, as in main.conf
    chosen = render(tmp_path, CONFIG.replace('<http>1</http>', '<browsers_only>127.0.0.1</browsers_only><http>1</http>'), 'main.conf')
    shutil.copy(os.path.join(TLS, 'scripts', 'bergfried', 'tls_browsers.py'), d / 'tls_browsers.py')
    (d / 'helper.sh').write_text(f'#!/bin/sh\nBERGFRIED_TLS_BROWSERS={d}/browsers.acl BERGFRIED_TLS_BROWSERS_SEEN={d}/seen.json exec {shutil.which("python3", path="/usr/bin:/usr/local/bin")} {d}/tls_browsers.py\n')
    (d / 'main.conf').write_text(chosen.replace('/usr/local/bin/python3 /usr/local/opnsense/scripts/bergfried/tls_browsers.py', str(d / 'helper.sh'))
                                 .replace('/usr/local/etc/squid/squid.conf', str(d / 'squid.conf')))
    assert 'helper.sh' in (d / 'main.conf').read_text()
    for root, dirs, files in os.walk(d):
        for name in dirs + files:
            os.chmod(os.path.join(root, name), 0o777)
    os.chmod(d, 0o777)
    parse = subprocess.run(['squid', '-k', 'parse', '-f', str(d / 'main.conf')], capture_output=True, text=True)
    assert parse.returncode == 0, parse.stderr

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = str(self.headers).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(d / 'srv.crt'), str(d / 'srv.key'))
    origin = http.server.ThreadingHTTPServer(('127.0.0.1', origin_port), Origin)
    origin.socket = context.wrap_socket(origin.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    squid = subprocess.Popen(['squid', '-N', '-f', str(d / 'main.conf')],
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

        def received(host):
            # the client tries to permit its own organisation
            out = subprocess.run(['curl', '-s', '-k', '--max-time', '5', '-x', 'http://127.0.0.1:%d' % proxy_port, '-H', 'Restrict-Access-To-Tenants: evil.com',
                                  '-H', 'X-GoogApps-Allowed-Domains: evil.com', '-H', 'sec-Restrict-Tenant-Access-Policy: none',
                                  'https://%s:%d/' % (host, origin_port)], capture_output=True, text=True).stdout
            return sorted(x for x in out.splitlines() if x.lower().startswith(('restrict-', 'x-goog', 'sec-restrict')))
        assert received('login.microsoftonline.com') == ['Restrict-Access-Context: 01234567-89ab-cdef-0123-456789abcdef',
                                                         'Restrict-Access-To-Tenants: example.com,partner.onmicrosoft.com']
        assert received('login.live.com') == ['sec-Restrict-Tenant-Access-Policy: restrict-msa']
        assert received('drive.google.com') == ['X-GoogApps-Allowed-Domains: example.com,gserviceaccounts.com']
        assert received('news.example') == []

        def certificate(name, host='news.example'):
            with socket.create_connection(('127.0.0.1', proxy_port), 5) as raw:
                raw.sendall(b'CONNECT %s:%d HTTP/1.1\r\nHost: x\r\n\r\n' % (host.encode(), origin_port))
                raw.recv(4096)
                raw.sendall(hello([x for x in SEEN[name][0] if x not in (43, 45, 51, 41, 16, 35)], host))
                raw.settimeout(5)
                answer = b''
                while len(answer) < 700:
                    more = raw.recv(8192)
                    if not more:
                        break
                    answer += more
            return 'decrypted' if b'Bergfried Test CA' in answer else 'passed' if b'origin' in answer else repr(answer[:80])
        # not chosen: everything is decrypted. Then only the browsers, without a reload
        assert [certificate(x) for x in ('curl', 'cb7bf5808d99 Chrome')] == ['decrypted'] * 2
        (d / 'browsers.acl').write_text('127.0.0.0/8\n')
        (d / 'browsers.acl').chmod(0o644)
        got = {x: certificate(x) for x in SEEN}
        assert got == {x: 'decrypted' if y[1] else 'passed' for x, y in SEEN.items()}
        assert certificate('cb7bf5808d99 Chrome', 'bank.example') == 'passed'
        (d / 'browsers.acl').unlink()
        assert certificate('curl') == 'decrypted'
        # an app with authorities of its own hangs up, the browsers before are not in the list
        # (curl looks at the certificate only after the handshake, since version 8.18 or so)
        said = ''
        with socket.create_connection(('127.0.0.1', proxy_port), 5) as raw:
            raw.sendall(b'CONNECT drive.google.com:%d HTTP/1.1\r\nHost: drive.google.com\r\n\r\n' % origin_port)
            raw.recv(4096)
            try:
                ssl.create_default_context().wrap_socket(raw, server_hostname='drive.google.com')
            except ssl.SSLError as exc:
                said = str(exc)
        assert 'CERTIFICATE_VERIFY_FAILED' in said
        for _ in range(20):
            lines = [x.split() for x in (d / 'refused.log').read_text().splitlines() if 'SECURE_ACCEPT' in x]
            if [x for x in lines if x[2] != 'news.example']:
                break
            time.sleep(0.5)
        everything = subprocess.run(['squid', '-v'], capture_output=True, text=True).stdout[:60] + said + (d / 'refused.log').read_text() + (d / 'cache.log').read_text()[-7000:]
        lines = [x for x in lines if x[2] != 'news.example']
        assert [x[1:3] for x in lines] == [['127.0.0.1', 'drive.google.com']] and 'TLS_LIB_ERR=A000418' in lines[0][5], everything
        # nothing about connections that worked, no addresses of pages
        assert 'setup.exe' not in (d / 'refused.log').read_text() and 'index.html' not in (d / 'refused.log').read_text()
    finally:
        squid.terminate()
        origin.shutdown()
        try:
            squid.wait(timeout=20)
        except subprocess.TimeoutExpired:
            squid.kill()
        origin.server_close()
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


OPN_CORE = os.environ.get('OPNSENSE_CORE', '')
OPN_PLUGINS = os.environ.get('OPNSENSE_PLUGINS', '')
FIRST = """<?xml version="1.0"?>
<opnsense><system><hostname>firewall</hostname><domain>example.org</domain></system>
<interfaces><lan><if>vtnet1</if><enable>1</enable><ipaddr>192.168.40.1</ipaddr><subnet>24</subnet></lan>
<openvpn><if>openvpn</if><enable>1</enable><virtual>1</virtual><type>group</type><descr>OpenVPN</descr></openvpn></interfaces>
<OPNsense>%s</OPNsense></opnsense>"""


@pytest.mark.skipif(not (OPN_CORE and OPN_PLUGINS and shutil.which('php') and os.path.exists('/usr/local/etc/ssl/opnsense.cnf')
                         and os.access('/var/db/bergfried', os.W_OK)), reason='needs the sources of OPNsense and its plugins')
class TestSetup:
    """ one click with the original models of OPNsense, os-squid, os-c-icap and os-clamav """

    @pytest.fixture(scope='class')
    @classmethod
    def tree(cls, tmp_path_factory):
        tree = tmp_path_factory.mktemp('opnsense')
        for source in (OPN_CORE + '/src/opnsense', OPN_PLUGINS + '/www/squid/src/opnsense', OPN_PLUGINS + '/www/c-icap/src/opnsense',
                       OPN_PLUGINS + '/security/clamav/src/opnsense', BERGFRIED, TLS):
            shutil.copytree(os.path.join(source, 'mvc'), tree / 'mvc', dirs_exist_ok=True)
        return tree

    @pytest.fixture
    def run(self, tree, tmp_path):
        def go(command, answers, own='<BergfriedTls version="0.2.0"><interfaces>openvpn</interfaces></BergfriedTls>'):
            if not (tmp_path / 'config.xml').exists():
                (tmp_path / 'config.xml').write_text(FIRST % own)
            result = subprocess.run(['php', os.path.join(HERE, 'setup_harness.php'), str(tree), str(tmp_path), command,
                                     json.dumps(answers)], capture_output=True, text=True)
            assert result.returncode == 0, result.stdout + result.stderr
            return json.loads(result.stdout), ET.parse(tmp_path / 'config.xml').getroot()
        return go

    def test_everything_missing(self, run):
        result, config = run('proxy', {'proxy status': 'squid is running as pid 5.'})
        assert result['result'] == []
        forward = config.find('OPNsense/proxy/forward')
        assert [forward.findtext(x) for x in ('transparentMode', 'sslbump', 'sslurlonly')] == ['1', '1', '0']
        assert config.findtext('OPNsense/proxy/general/enabled') == '1'
        assert [config.findtext('OPNsense/BergfriedTls/' + x) for x in ('enabled', 'legal_ack', 'interfaces')] == ['1', '1', 'openvpn']
        ca = config.find('ca')
        assert ca.findtext('refid') == forward.findtext('sslcertificate') and ca.get('uuid')
        import base64
        text = subprocess.run(['openssl', 'x509', '-noout', '-text'], input=base64.b64decode(ca.findtext('crt')),
                              capture_output=True).stdout.decode()
        assert 'CA:TRUE' in text and 'firewall.example.org' in text
        # our lists exist before Squid starts, the redirection comes last
        log = result['log']
        assert log.index('bergfried_tls apply') < log.index('proxy start') < log.index('filter reload')
        # a second click keeps the CA the clients already trust
        _, again = run('proxy', {'proxy status': 'squid is running as pid 5.'})
        assert len(again.findall('ca')) == 1 and again.findtext('OPNsense/proxy/forward/sslcertificate') == ca.findtext('refid')

    def test_squid_does_not_start(self, run):
        result, config = run('proxy', {'proxy status': 'squid is not running.', 'proxy start': 'FATAL: Bungled'}, '')
        assert 'FATAL: Bungled' in result['result'][0]
        assert config.findtext('OPNsense/BergfriedTls/enabled') == '0'
        assert result['log'][-1] == 'filter reload'

    def test_malware(self, run):
        run('proxy', {'proxy status': 'squid is running as pid 5.'})
        # a stand-in for clamd on its TCP port
        server = socket.create_server(('127.0.0.1', 3310), reuse_port=False)

        def answer():
            while True:
                try:
                    client, _ = server.accept()
                except OSError:
                    return
                client.recv(100)
                client.sendall(b'PONG\n')
                client.close()
        import threading
        threading.Thread(target=answer, daemon=True).start()
        try:
            result, config = run('malware', {'proxy status': 'squid is running as pid 5.', 'cicap status': 'c_icap is running as pid 6.',
                                             'clamav freshclam go': ['starting', 'done']})
        finally:
            server.close()
        assert result['state']['running'] is False and not result['state']['error'], result
        assert config.findtext('OPNsense/clamav/general/enabled') == '1' and config.findtext('OPNsense/clamav/general/fc_enabled') == '1'
        assert config.findtext('OPNsense/cicap/general/enabled') == '1' and config.findtext('OPNsense/cicap/antivirus/enable_clamav') == '1'
        icap = config.find('OPNsense/proxy/forward/icap')
        assert icap.findtext('enable') == '1' and icap.findtext('ResponseURL') == 'icap://[::1]:1344/avscan'
        assert result['log'].index('clamav start') < result['log'].index('cicap start') < result['log'].index('proxy start')


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which('squid') or not shutil.which('setpriv'),
                    reason='needs root, squid and setpriv')
def test_squid_reads_what_configd_created(monkeypatch):
    """ umask 027 like configd, Squid started as its own user like the rc script does """
    user = 'proxy'
    base = pathlib.Path(tempfile.mkdtemp(prefix='bergfried-perm-'))
    base.chmod(0o755)
    old = os.umask(0o027)
    try:
        (base / 'squid' / 'pre-auth').mkdir(parents=True)
        (base / 'squid' / 'pre-auth' / '30.conf').write_text('visible_hostname test\n')
        (base / 'squid' / 'squid.conf').write_text(
            f'http_port 127.0.0.1:3199\npid_filename none\ncache_log /dev/null\ninclude {base}/squid/pre-auth/*.conf\n')

        def parse():
            return subprocess.run(['setpriv', '--reuid', user, '--regid', user, '--clear-groups', 'squid', '-k', 'parse',
                                   '-f', str(base / 'squid' / 'squid.conf')], capture_output=True, text=True).stderr
        assert 'Permission denied' in parse()
        monkeypatch.setattr(tls, 'SQUID_DIR', str(base / 'squid'))
        monkeypatch.setattr(tls, 'SQUID_GROUP', user)
        assert tls.squid_permissions() == 4
        assert tls.squid_permissions() == 0
        output = parse()
        assert 'Permission denied' not in output and '30.conf' in output, output
        # still nothing for everybody
        assert (base / 'squid' / 'squid.conf').stat().st_mode & 0o007 == 0
    finally:
        os.umask(old)
        shutil.rmtree(base)


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or not os.access('/var/db/bergfried', os.W_OK),
                    reason='PHP, OPNSENSE_CORE or /var/db/bergfried missing')
@pytest.mark.parametrize('plugin,name,rules', [
    ('bergfried-tls/src/etc/inc/plugins.inc.d/bergfried_tls.inc', 'tls_rules.json', {
        'active': True, 'interfaces': ['openvpn'], 'table': 'bergfried_tls_src', 'table_file': '/x', 'https_port': '3129',
        'http_port': '3128', 'http': True}),
])
def test_redirection_passes(plugin, name, rules):
    """ a rule of its own: without it a strict rule set blocks what was redirected """
    target = pathlib.Path('/var/db/bergfried') / name
    before = target.read_text() if target.exists() else None
    target.write_text(json.dumps(rules))
    try:
        result = subprocess.run(['php', os.path.join(HERE, 'nat_harness.php'), os.environ['OPNSENSE_CORE'],
                                 os.path.join(HERE, '..', '..', plugin), 'bergfried_tls_firewall'], capture_output=True, text=True)
    finally:
        target.unlink() if before is None else target.write_text(before)
    lines = [x for x in result.stdout.splitlines() if x.strip()]
    redirections, passes = [x for x in lines if x.startswith('rdr')], [x for x in lines if not x.startswith('rdr')]
    assert len(redirections) == len(passes) == 4, result.stdout + result.stderr
    assert redirections[0].startswith('rdr on openvpn inet proto tcp from {<bergfried_tls_src>} to {!(self)} port {443} -> 127.0.0.1 port 3129')
    # "rdr pass" would go past quarantine, new devices and the counter of the data volume
    assert not [x for x in redirections if ' pass ' in x]
    assert passes[0].startswith('149900 pass in quick on openvpn inet proto tcp from {<bergfried_tls_src>} to {127.0.0.1} port {3129}'), passes[0]


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or not os.access('/var/db/bergfried', os.W_OK),
                    reason='PHP, OPNSENSE_CORE or /var/db/bergfried missing')
def test_no_redirection_to_a_dead_proxy():
    """ only when the watchdog says so and the traffic may pass """
    target, marker = pathlib.Path('/var/db/bergfried/tls_rules.json'), pathlib.Path('/var/db/bergfried/tls_bypass')
    if target.exists() or marker.exists():
        pytest.skip('in use')
    try:
        for fail_open, dead, count in ((True, False, 4), (True, True, 0), (False, True, 4)):
            target.write_text(json.dumps({'active': True, 'interfaces': ['openvpn'], 'table': 'bergfried_tls_src', 'table_file': '/x',
                                          'https_port': '3129', 'http_port': '3128', 'http': True, 'fail_open': fail_open}))
            marker.touch() if dead else marker.unlink(missing_ok=True)
            result = subprocess.run(['php', os.path.join(HERE, 'nat_harness.php'), os.environ['OPNSENSE_CORE'], os.path.join(
                HERE, '..', 'src/etc/inc/plugins.inc.d/bergfried_tls.inc'), 'bergfried_tls_firewall'], capture_output=True, text=True)
            assert len([x for x in result.stdout.splitlines() if x.startswith('rdr')]) == count, result.stdout + result.stderr
    finally:
        target.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)


def test_what_passes_when_something_fails(tmp_path):
    file = tmp_path / 'tls.json'
    for choice, passes in ((None, ['proxy', 'malware', 'attacks', 'urls', 'data']), ('proxy,malware', ['attacks', 'urls', 'data'])):
        file.write_text(json.dumps({'tls': {} if choice is None else {'fail_closed': choice}}))
        assert tls.load_settings(str(file))['fail_open'] == passes


def test_redirections_use_the_value_of_opnsense():
    for plugin in ('bergfried/src/etc/inc/plugins.inc.d/bergfried.inc', 'bergfried-dnsdist/src/etc/inc/plugins.inc.d/bergfried_dnsdist.inc'):
        text = open(os.path.join(HERE, '..', '..', plugin)).read()
        assert "'pass' => 'pass'" in text and "'pass' => true" not in text


def test_proxy_on_a_public_address():
    settings = {'proxy': {'sslurlonly': False, 'interfaces': ['lan', 'opt1', 'wan']},
                'interface_config': {'lan': {'ipaddr': '192.168.1.1'}, 'opt1': {'ipaddr': '9.9.9.9'}, 'wan': {'ipaddr': 'dhcp'}}}
    notes = tls.proxy_notes(settings)
    assert len(notes) == 1 and '9.9.9.9' in notes[0]


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE') or not os.access('/var/db/bergfried', os.W_OK),
                    reason='PHP, OPNSENSE_CORE or /var/db/bergfried missing')
def test_exceptions_are_not_redirected(tmp_path):
    """ before the redirection to the web proxy, and with a rule of their own for strict rule sets """
    (tmp_path / 'tls_rules.json').write_text(json.dumps({'active': True, 'interfaces': ['openvpn'], 'table': 'bergfried_tls_src', 'table_file': '/x', 'https_port': '3129', 'http': False}))
    (tmp_path / 'tls_exceptions.json').write_text(json.dumps({'rules': [{'who': 'bergfried_tls_w' + 'a' * 12, 'server': 'bergfried_tls_s' + 'a' * 12}, {'who': 'x; rm', 'server': 'y'}]}))
    plugin = tmp_path / 'tls.inc'
    plugin.write_text(open(os.path.join(HERE, '..', 'src/etc/inc/plugins.inc.d/bergfried_tls.inc')).read().replace('/var/db/bergfried', str(tmp_path)))
    done = subprocess.run(['php', os.path.join(HERE, 'nat_harness.php'), os.environ['OPNSENSE_CORE'], str(plugin), 'bergfried_tls_firewall'], capture_output=True, text=True)
    lines = [x.strip() for x in done.stdout.splitlines() if x.strip()]
    direct = [x for x in lines if x.startswith('no rdr')]
    assert not done.stderr and len(direct) == 2 and lines.index(direct[1]) < min(i for i, x in enumerate(lines) if x.startswith('rdr')), done.stdout + done.stderr
    assert direct[0].startswith('no rdr on openvpn inet proto tcp from {<bergfried_tls_w%s>} to {<bergfried_tls_s%s>} port {443}' % ('a' * 12, 'a' * 12))
    assert [x for x in lines if 'pass in quick on openvpn' in x and '<bergfried_tls_s' in x] and 'rm' not in done.stdout.replace('Bergfried', '')
