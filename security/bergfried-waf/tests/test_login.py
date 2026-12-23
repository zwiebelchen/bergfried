"""
Sign-in in front of web sites: the real daemon with a small OpenID Connect provider.
"""
import base64
import hashlib
import http.server
import json
import re
import ssl
import subprocess
import threading
import time
import urllib.parse

import pytest

from test_waf import ATTACK, SITE, config, daemon, pki, requests, script, start, waf, web  # noqa: F401


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


class Provider(http.server.BaseHTTPRequestHandler):
    """ knows one code, answers with the token the test wants """
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def answer(self, value, status=200):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        o = self.server.o
        if self.path.endswith('/openid-configuration'):
            self.answer({'issuer': o.issuer, 'authorization_endpoint': o.issuer + '/authorize', 'token_endpoint': o.issuer + '/token', 'jwks_uri': o.issuer + '/keys'})
        else:
            self.answer({'keys': [{'kty': 'RSA', 'use': 'sig', 'kid': o.kid, 'n': o.modulus, 'e': 'AQAB'}]})

    def do_POST(self):
        o = self.server.o
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode()))
        o.forms.append(form)
        good = form['client_secret'] == 'geheim' and form['code'] == 'c0de' and b64(hashlib.sha256(form['code_verifier'].encode()).digest()) == o.challenge
        self.answer({'id_token': o.token()} if good else {'error': 'invalid_grant', 'error_description': 'AADSTS70000 wrong'}, 200 if good else 400)


class Oidc:
    def __init__(self, pki, tmp_path):
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Provider)
        self.server.o = self
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        (tmp_path / 'chain.pem').write_text((pki / 'web.crt').read_text() + (pki / 'mid.crt').read_text())
        context.load_cert_chain(tmp_path / 'chain.pem', pki / 'web.key')
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.issuer = 'https://localhost:%d' % self.server.server_address[1]
        self.dir, self.forms, self.kid, self.sign_with = tmp_path, [], 'k1', pki / 'web.key'
        text = subprocess.run(['openssl', 'rsa', '-in', str(pki / 'web.key'), '-noout', '-modulus'], capture_output=True, text=True).stdout
        self.modulus = b64(bytes.fromhex(text.strip().split('=')[1]))
        self.alg, self.claims, self.nonce, self.challenge = 'RS256', {}, '', ''

    def settings(self, page=''):
        return {'issuer': self.issuer, 'client': 'app-1', 'secret': 'geheim', 'key': base64.b64encode(b'k' * 32).decode(), 'page': page}

    def token(self):
        claims = dict({'iss': self.issuer, 'aud': 'app-1', 'exp': time.time() + 600, 'nonce': self.nonce, 'sub': 's1',
                       'preferred_username': 'Max@Example.com', 'groups': ['G-1']}, **self.claims)
        text = b64(json.dumps({'alg': self.alg, 'kid': self.kid}).encode()) + '.' + b64(json.dumps({k: v for k, v in claims.items() if v is not None}).encode())
        signature = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.sign_with)], input=text.encode(), capture_output=True, check=True).stdout
        return text + '.' + ('' if self.alg == 'none' else b64(signature))


@pytest.fixture()
def oidc(pki, tmp_path):  # noqa: F811
    result = Oidc(pki, tmp_path)
    yield result
    result.server.shutdown()


HTML = {'Accept': 'text/html,*/*'}


def cookies(headers):
    return {x.split('=', 1)[0]: x.split('=', 1)[1].split(';')[0] for x in headers.get_all('Set-Cookie') or []}


def jar(values):
    return {'Cookie': '; '.join('%s=%s' % x for x in values.items())}


def begin(w, oidc, path='/reports?a=1', host='www.example.com'):
    status, headers, _ = w.ask(path, host=host, headers=HTML)
    assert status == 302
    where = urllib.parse.urlsplit(headers['Location'])
    q = dict(urllib.parse.parse_qsl(where.query))
    assert headers['Location'].startswith(oidc.issuer + '/authorize?') and q['redirect_uri'] == 'https://%s/.bergfried/callback' % host
    oidc.nonce, oidc.challenge = q['nonce'], q['code_challenge']
    return q['state'], cookies(headers)


def finish(w, state, have, host='www.example.com', code='c0de'):
    return w.ask('/.bergfried/callback?code=%s&state=%s' % (code, state), host=host, headers=dict(HTML, **jar(have)))


def site(**login):
    return dict(SITE, login=login)


def test_sign_in(start, oidc):  # noqa: F811
    w = start(site(users=['max@example.com'], hours=2), provider=oidc.settings())
    state, have = begin(w, oidc)
    status, headers, _ = finish(w, state, have)
    assert (status, headers['Location']) == (303, '/reports?a=1')
    raw = [x for x in headers.get_all('Set-Cookie') if x.startswith('__Host-bergfried=')][0]
    assert all(x in raw for x in ('Path=/', 'Max-Age=7200', 'HttpOnly', 'Secure', 'SameSite=Lax')) and 'example' not in raw.lower()
    session = {'__Host-bergfried': cookies(headers)['__Host-bergfried']}
    assert not requests()
    # the server learns who it is, not our cookie, and a client can not say who it is
    status, _, body = w.ask('/reports', headers={'Cookie': 'a=b; __Host-bergfried=%s; c=d' % session['__Host-bergfried'], 'Remote-User': 'admin', 'Remote_User': 'admin',
                                                 'X-Forwarded-User': 'admin', 'Connection': 'X-Forwarded-User, Remote-User'})
    assert status == 200
    seen = requests()[-1][2]
    assert seen['cookie'] == 'a=b; c=d' and seen['x-forwarded-user'] == seen['remote-user'] == 'max@example.com' and 'remote_user' not in seen
    # rules still count for signed in users, and the log names them
    assert w.ask(ATTACK, headers=jar(session))[0] == 403
    events = w.events()
    assert events[0]['user'] == 'max@example.com' and events[0]['rules'] == [{'id': 0, 'text': 'signed in'}] and events[-1]['user'] == 'max@example.com'
    # another site does not accept it, nor a changed one
    assert w.ask('/', host='a.cloud.example.com', headers=dict(HTML, **jar(session)))[0] == 302
    bad = session['__Host-bergfried']
    assert w.ask('/', headers=dict(HTML, **jar({'__Host-bergfried': bad[:-3] + ('AAA' if bad[-3:] != 'AAA' else 'BBB')})))[0] == 302
    # sign out
    status, headers, _ = w.ask('/.bergfried/logout', headers=jar(session))
    assert status == 200 and 'Max-Age=0' in headers['Set-Cookie']


def test_nobody_without(start, oidc):  # noqa: F811
    w = start(site(), provider=oidc.settings())
    assert w.ask('/')[0] == 401 and w.ask('/', method='POST', body=b'x', headers=HTML)[0] == 401
    assert w.ask('/', headers=dict(HTML, Upgrade='websocket', Connection='Upgrade'))[0] == 401
    assert w.ask('/', headers={'Remote-User': 'admin'})[0] == 401
    # a cookie of the sign-in is no session
    _, have = begin(w, oidc)
    assert w.ask('/', headers=dict(HTML, **jar({'__Host-bergfried': list(have.values())[0]})))[0] == 302
    assert not requests()


@pytest.mark.parametrize('change', [{'aud': 'app-2'}, {'aud': ['app-1', 'app-2']}, {'iss': 'https://evil.example'}, {'nonce': 'other'}, {'nonce': None},
                                    {'exp': 1}, {'nbf': time.time() + 9999}])
def test_wrong_tokens(start, oidc, change):  # noqa: F811
    w = start(site(), provider=oidc.settings())
    state, have = begin(w, oidc)
    oidc.claims = change
    status, headers, _ = finish(w, state, have)
    assert status == 502 and '__Host-bergfried' not in cookies(headers)


def test_wrong_signatures(start, oidc, pki):  # noqa: F811
    w = start(site(), provider=oidc.settings())
    for change in ({'alg': 'none'}, {'alg': 'HS256'}, {'sign_with': pki / 'root.key'}, {'kid': 'k9'}):
        state, have = begin(w, oidc)
        old = {k: getattr(oidc, k) for k in change}
        for k, v in change.items():
            setattr(oidc, k, v)
        assert finish(w, state, have)[0] == 502, change
        for k, v in old.items():
            setattr(oidc, k, v)
    state, have = begin(w, oidc)
    assert finish(w, state, have)[0] == 303


def test_state(start, oidc):  # noqa: F811
    w = start(site(), provider=oidc.settings())
    state, have = begin(w, oidc)
    other, more = begin(w, oidc, '/b')
    # without the cookie of this browser, with a foreign state, for another site
    assert finish(w, state, {})[0] == 400 and finish(w, 'x' * 43, have)[0] == 400 and finish(w, state, more)[0] == 400
    assert finish(w, state, have, host='a.cloud.example.com')[0] == 400
    assert finish(w, other, dict(have, **more), code='wrong')[0] == 502
    # two tabs at once
    assert finish(w, other, dict(have, **more))[1]['Location'] == '/b'
    # never to another site
    for path in ('//evil.example/', '/\\evil.example'):
        state, have = begin(w, oidc, path)
        assert finish(w, state, have)[1]['Location'] in ('/', '/%5Cevil.example', '/')


def test_who_may(start, oidc):  # noqa: F811
    w = start(site(users=['eva@example.com'], groups=['g-1']), provider=oidc.settings())

    def attempt(**claims):
        oidc.claims = claims
        state, have = begin(w, oidc)
        status, _, body = finish(w, state, have)
        return status, w.events()[-1]['rules'][0]['text']
    assert attempt() == (303, 'signed in')
    assert attempt(groups=['g-2']) == (403, 'sign-in refused: not in the list of the allowed')
    assert attempt(groups=['g-2'], preferred_username='EVA@example.com') == (303, 'signed in')
    assert attempt(groups=None) == (403, 'sign-in refused: the provider sends no groups')
    assert 'too many groups' in attempt(groups=None, _claim_names={'groups': 'src1'})[1]
    # an address nobody has checked is not a name
    assert attempt(groups=[], preferred_username=None, email='eva@example.com')[0] == 403
    assert attempt(groups=[], preferred_username=None, email='eva@example.com', email_verified=True)[0] == 303


def test_exceptions_of_the_sign_in(start, oidc):  # noqa: F811
    w = start(site(open=['/hook/']), provider=oidc.settings())
    assert w.ask('/hook/a')[0] == 200 and w.ask('/hook')[0] == 200
    for path in ('/hooks', '/hook/../secret', '/hook/%2e%2e/secret', '/hook/..%2fsecret', '/hook/..;/secret', '/hook/x%5c..%5c..%5csecret', '/hook//../secret', '/hook/%252e%252e/x'):
        assert w.ask(path)[0] == 401, path


def test_exempt_network(start, oidc):  # noqa: F811
    w = start(site(exempt=['10.0.0.0/8', '127.0.0.1']), provider=oidc.settings())
    assert w.ask('/')[0] == 200 and 'remote-user' not in requests()[-1][2]


def test_not_set_up(start):  # noqa: F811
    w = start(site(), dict(SITE, name='Open', hosts=['logon.example.com']))
    assert w.ask('/', headers=HTML)[0] == 503 and w.ask('/', host='logon.example.com')[0] == 200


def test_logon_page(start, oidc, tmp_path, monkeypatch):  # noqa: F811
    w = start(SITE, provider=oidc.settings('logon.example.com'), logons=str(tmp_path / 'logons.jsonl'))
    state, have = begin(w, oidc, '/', host='logon.example.com')
    status, headers, _ = finish(w, state, have, host='logon.example.com')
    status, _, body = w.ask('/', host='logon.example.com', headers=dict(HTML, **jar(cookies(headers))))
    # 127.0.0.1 is no address of a client
    assert status == 200 and b'max@example.com, 127.0.0.1' in body and b'nothing changes' in body and (tmp_path / 'logons.jsonl').read_text() == ''


def test_settings(script, pki, tmp_path, monkeypatch):  # noqa: F811
    from lib import identity_entra

    class Entra:
        asked = 0

        def __init__(self, config):
            assert config == {'tenant': 'example.com', 'client': 'app-1', 'secret': 'geheim'}

        def group_id(self, name):
            Entra.asked += 1
            if name == 'Gone':
                raise identity_entra.GroupMissing('x')
            return 'id-of-' + name.lower()
    monkeypatch.setattr(identity_entra, 'Entra', Entra)
    extra = '<login>1</login><allow>%s</allow><login_open>/hook/</login_open><login_hours>4</login_hours>'
    text = config(pki).replace('<BergfriedWaf>', '<BergfriedIdentity><entra_tenant>example.com</entra_tenant><entra_client>app-1</entra_client><entra_secret>geheim</entra_secret>'
                               '</BergfriedIdentity><BergfriedWaf><logon_host>logon.example.com</logon_host><logon_certificate>w</logon_certificate>')

    def allow(value):
        (tmp_path / 'config.xml').write_text(text.replace('<paranoia>', extra % value + '<paranoia>', 1))
        answer = waf.apply()
        return answer, json.loads((tmp_path / 'state' / 'wafd.json').read_text())
    answer, result = allow('user:Eva@Example.com,group:Team,group:Gone')
    assert answer == 'OK 1 sites, Shop: group "Gone" not found in Entra ID'
    assert result['sites'][0]['login'] == {'users': ['eva@example.com'], 'groups': ['id-of-team'], 'exempt': [], 'open': ['/hook/'], 'hours': 4}
    assert result['provider']['issuer'] == 'https://login.microsoftonline.com/example.com/v2.0' and result['provider']['page'] == 'logon.example.com'
    # the page asks Microsoft nothing
    before = Entra.asked
    status = waf.status()
    assert Entra.asked == before and status['redirects'] == ['https://www.example.com/.bergfried/callback', 'https://*.cloud.example.com/.bergfried/callback', 'https://logon.example.com/.bergfried/callback']
    # nobody is not everybody
    assert allow('group:Gone')[1]['sites'][0]['login']['groups'] == ['nobody']
    # an outage at Microsoft changes nothing
    monkeypatch.setattr(Entra, 'group_id', lambda self, name: (_ for _ in ()).throw(identity_entra.EntraError('down')))
    answer, result = allow('group:Team')
    assert 'down' in answer and result['sites'][0]['login']['groups'] == ['id-of-team']
    key = result['provider']['key']
    assert re.fullmatch(r'[A-Za-z0-9+/]{43}=', key) and allow('group:Team')[1]['provider']['key'] == key
