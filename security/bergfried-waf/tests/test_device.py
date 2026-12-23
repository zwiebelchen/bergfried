"""
Own devices only: the real daemon asks for a certificate of the own authority.
"""
import base64
import http.client
import json
import ssl
import subprocess

import pytest

from test_login import HTML, begin, finish, oidc  # noqa: F401
from test_waf import ATTACK, SITE, daemon, openssl, pki, requests, script, start, waf, web  # noqa: F401


@pytest.fixture(scope='session')
def devices(tmp_path_factory):
    """ two authorities, certificates for clients, for a server, a revoked one and one of an intermediate authority """
    d = tmp_path_factory.mktemp('devices')
    (d / 'ca.ext').write_text('basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
    (d / 'client.ext').write_text('extendedKeyUsage=clientAuth\n')
    (d / 'server.ext').write_text('extendedKeyUsage=serverAuth\n')
    for name in ('own', 'foreign', 'sub', 'laptop', 'stolen', 'branch', 'server', 'evil', 'old'):
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=' + name, cwd=d)
    for name in ('own', 'foreign'):
        openssl('x509', '-req', '-in', name + '.csr', '-signkey', name + '.key', '-days', '60', '-extfile', 'ca.ext', '-out', name + '.crt', cwd=d)
    for name, by, ext, days in (('sub', 'own', 'ca', '60'), ('laptop', 'own', 'client', '60'), ('stolen', 'own', 'client', '60'), ('branch', 'sub', 'client', '60'),
                                ('server', 'own', 'server', '60'), ('evil', 'foreign', 'client', '60')):
        openssl('x509', '-req', '-in', name + '.csr', '-CA', by + '.crt', '-CAkey', by + '.key', '-CAcreateserial', '-days', days, '-extfile', ext + '.ext', '-out', name + '.crt', cwd=d)
    (d / 'chain.crt').write_text((d / 'branch.crt').read_text() + (d / 'sub.crt').read_text())
    (d / 'index.txt').write_text('')
    (d / 'ca.cnf').write_text('[ca]\ndefault_ca=x\n[x]\ndatabase=index.txt\ndefault_md=sha256\ndefault_crl_days=30\ncrl_extensions=e\n[e]\nauthorityKeyIdentifier=keyid\n')
    (d / 'v1.cnf').write_text((d / 'ca.cnf').read_text().replace('crl_extensions=e\n', ''))
    openssl('ca', '-config', 'v1.cnf', '-cert', 'own.crt', '-keyfile', 'own.key', '-gencrl', '-out', 'v1.crl', cwd=d)
    for ca in ('own', 'foreign'):
        openssl('ca', '-config', 'ca.cnf', '-cert', ca + '.crt', '-keyfile', ca + '.key', '-revoke', 'stolen.crt', cwd=d) if ca == 'own' else None
        openssl('ca', '-config', 'ca.cnf', '-cert', ca + '.crt', '-keyfile', ca + '.key', '-gencrl', '-out', ca + '.crl', cwd=d)
    return d


def ask(w, devices, cert=None, path='/', host='www.example.com', sni=None, key=None, headers=None):  # noqa: F811
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    if cert:
        context.load_cert_chain(devices / (cert + '.crt'), devices / ((key or cert) + '.key'))
    connection = http.client.HTTPSConnection('127.0.0.1', w.ports['https'], context=context, timeout=10)
    import socket
    connection.sock = context.wrap_socket(socket.create_connection(('127.0.0.1', w.ports['https']), 10), server_hostname=sni or host)
    connection.request('GET', path, headers=dict({'Host': host, 'Accept': 'text/html', 'User-Agent': 'Mozilla/5.0'}, **headers or {}))
    answer = connection.getresponse()
    text = answer.read().decode()
    connection.close()
    return answer.status, text


def device(devices, **more):  # noqa: F811
    return dict({'ca': (devices / 'own.crt').read_text(), 'crl': [(devices / 'own.crl').read_text()], 'exempt': [], 'open': []}, **more)


def test_only_own_devices(start, devices):  # noqa: F811
    w = start(dict(SITE, device=device(devices, open=['/hook/'])))
    requests()
    status, text = ask(w, devices)
    assert status == 403 and 'device of the company: no certificate' in text
    for cert, reason in (('evil', 'own authority'), ('server', 'not for clients'), ('stolen', 'revoked')):
        status, text = ask(w, devices, cert)
        assert status == 403 and reason in text, cert
    assert requests() == []
    assert ask(w, devices, 'laptop')[0] == 200
    assert ask(w, devices, 'chain', key='branch')[0] == 200
    assert ask(w, devices, 'laptop', ATTACK)[0] == 403
    # everybody, but only below this path
    assert ask(w, devices, path='/hook/x')[0] == 200 and ask(w, devices, path='/hook/../x')[0] == 403
    events = [(x['user'] if 'user' in x else '', x['rules'][0]['text']) for x in w.events() if x['rules'][0]['id'] == 0]
    assert ('stolen', 'device refused: the certificate has been revoked') in events and ('evil' in [x[0] for x in events])


def test_other_sites_are_not_asked(start, devices):  # noqa: F811
    w = start(dict(SITE, device=device(devices)), dict(SITE, name='open', hosts=['a.cloud.example.com']))
    assert ask(w, devices, host='a.cloud.example.com')[0] == 200
    # a connection to the open site does not lead to the protected one, with or without a certificate
    assert ask(w, devices, 'laptop', sni='a.cloud.example.com')[0] == 421
    assert ask(w, devices, sni='a.cloud.example.com')[0] == 421
    question = lambda name: subprocess.run(['openssl', 's_client', '-connect', '127.0.0.1:%d' % w.ports['https'], '-servername', name],  # noqa: E731
                                           input='', capture_output=True, text=True, timeout=20).stdout
    assert 'CN = own' in question('www.example.com').replace('CN=own', 'CN = own') and 'No client certificate CA names sent' in question('a.cloud.example.com')


def test_without_authority(start, devices):  # noqa: F811
    w = start(dict(SITE, device={'ca': '', 'crl': [], 'exempt': [], 'open': []}))
    assert ask(w, devices, 'laptop')[0] == 403


def test_unreadable_list(start, devices):  # noqa: F811
    """ closes this site, not the others """
    w = start(dict(SITE, device=device(devices, crl=[(devices / 'v1.crl').read_text()])), dict(SITE, name='open', hosts=['a.cloud.example.com']))
    assert ask(w, devices, 'laptop')[0] == 403 and ask(w, devices, host='a.cloud.example.com')[0] == 200


def test_exempt_network(start, devices):  # noqa: F811
    w = start(dict(SITE, device=device(devices, exempt=['127.0.0.0/8'])))
    assert ask(w, devices)[0] == 200


def test_device_and_sign_in(start, devices, oidc):  # noqa: F811
    w = start(dict(SITE, device=device(devices), login={'users': ['max@example.com']}), provider=oidc.settings())
    assert ask(w, devices)[0] == 403
    assert ask(w, devices, 'laptop')[0] == 302


def test_settings(devices, monkeypatch, tmp_path):  # noqa: F811
    code = lambda name: base64.b64encode((devices / name).read_bytes()).decode()  # noqa: E731
    config = tmp_path / 'config.xml'
    text = '''<opnsense><ca><refid>c1</refid><crt>%s</crt></ca><ca><refid>c2</refid><crt>%s</crt></ca>
<crl><refid>r1</refid><caref>c1</caref><text>%s</text></crl><crl><refid>r2</refid><caref>c2</caref><text>%s</text></crl>
<OPNsense><BergfriedWaf><enabled>1</enabled><sites><site uuid="s"><enabled>1</enabled><name>intern</name><hosts>a.example.com</hosts><backend>http://10.0.0.1</backend>
<device>1</device><device_ca>%s</device_ca><login_open>/hook/</login_open></site></sites></BergfriedWaf></OPNsense></opnsense>'''
    monkeypatch.setattr(waf, 'CONFIG', str(config))
    config.write_text(text % (code('own.crt'), code('foreign.crt'), code('own.crl'), code('foreign.crl'), 'c1'))
    found = waf.Settings()
    assert found.sites[0]['device'] == {'ca': (devices / 'own.crt').read_text(), 'crl': [(devices / 'own.crl').read_text()], 'exempt': [], 'open': ['/hook/']}
    config.write_text(text % (code('own.crt'), code('foreign.crt'), code('own.crl'), code('foreign.crl'), 'gone'))
    found = waf.Settings()
    assert found.sites[0]['device']['ca'] == '' and any('until then nobody' in x for x in found.problems)
    json.dumps(found.sites)
    config.write_text(text % (code('own.crt'), code('foreign.crt'), code('v1.crl'), code('foreign.crl'), 'c1'))
    assert any('version 2' in x for x in waf.Settings().problems)
