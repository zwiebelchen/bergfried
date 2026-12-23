"""
802.1X: logons at switches and access points, with the FreeRADIUS server of os-freeradius
"""
import json
import os
import re
import shutil
import subprocess
import time
from types import SimpleNamespace

import jinja2
import pytest

from test_identity import cli, store  # noqa: F401
from lib import identity_radius as radius

NOW = 1.8e9
SWITCH = '192.168.1.250'
PLUGIN = os.path.join(os.environ.get('OPNSENSE_PLUGINS', '/usr/plugins'), 'net/freeradius/src/opnsense/service/templates/OPNsense/Freeradius')
DEBIAN = '/etc/freeradius/3.0'


def packet(state, session, mac='00-1B-A9-11-22-01', stamp=NOW - 50, user='whatever the device likes', **more):
    lines = ['Acct-Status-Type = %s' % state, 'Acct-Session-Id = "%s"' % session, 'User-Name = "%s"' % user, 'Calling-Station-Id = "%s"' % mac,
             'Event-Timestamp = "Dec 23 2026 15:00:00 CET"'] + ['%s = %s' % (k.replace('_', '-'), v) for k, v in more.items()] + ['Timestamp = %d' % stamp]
    return time.ctime(stamp) + '\n' + ''.join('\t%s\n' % x for x in lines) + '\n'


def logon(inner='INTERN\\\\max', outer='anonymous', kind='PEAP', mac='00-1B-A9-11-22-01', stamp=NOW - 60, upn='', name='', switch=SWITCH):
    return '\t'.join((str(int(stamp)), switch, mac, kind, inner, outer, upn, name)) + '\n'


@pytest.fixture
def switch(tmp_path):
    def write(*texts, name=SWITCH, day=NOW):
        for text in texts:
            folder = tmp_path / 'radacct' / (name if '\n\t' in text else 'bergfried')
            folder.mkdir(parents=True, exist_ok=True)
            kind = 'detail' if '\n\t' in text else 'logon'
            with open(folder / ('%s-%s' % (kind, time.strftime('%Y%m%d', time.localtime(day)))), 'a') as handle:
                handle.write(text)
    (tmp_path / 'devices.json').write_text(json.dumps({'devices': {'00:1b:a9:11:22:01': {'addresses': ['192.168.1.7', 'fd00::7']}, '00:1b:a9:11:22:02': {'addresses': ['192.168.1.8']}}}))

    def users(now=NOW):
        return {x['address']: x['user'] for x in radius.collect(str(tmp_path / 'radacct'), str(tmp_path / 'devices.json'), now)}
    return write, users


def test_without_accounting(switch):
    write, users = switch
    assert users() == {}
    write(logon(), logon('erika@example.com', mac='001b.a911.2202'))
    assert users() == {'192.168.1.7': 'INTERN\\max', 'fd00::7': 'INTERN\\max', '192.168.1.8': 'erika@example.com'}
    # the timeout of the logons
    assert users(NOW + 481 * 60) == {}


def test_with_accounting(switch):
    write, users = switch
    write(logon(), packet('Start', 'a'), logon('erika', mac='00-1B-A9-11-22-02'), packet('Start', 'b', '00-1B-A9-11-22-02', Framed_IP_Address='192.168.1.99'))
    assert users() == {'192.168.1.7': 'INTERN\\max', 'fd00::7': 'INTERN\\max', '192.168.1.99': 'erika'}
    # longer than the timeout, the connection is still open
    assert '192.168.1.99' in users(NOW + 600 * 60)
    write(packet('Stop', 'a'))
    assert users() == {'192.168.1.99': 'erika'}
    # another switch was started again, then this one
    write(packet('Accounting-On', '', ''), name='192.168.1.251')
    assert users()
    write(packet('Accounting-On', '', '', stamp=NOW))
    assert users() == {}


def test_the_next_one_at_the_same_device(switch):
    write, users = switch
    write(logon(), packet('Start', 'a'), logon('erika', stamp=NOW - 30), packet('Start', 'b', stamp=NOW - 29), packet('Stop', 'a', stamp=NOW - 28))
    assert users()['192.168.1.7'] == 'erika'


def test_another_access_point(switch):
    write, users = switch
    write(logon(), packet('Start', 'a'), logon(stamp=NOW - 30, switch='192.168.1.251'))
    write(packet('Start', 'b', stamp=NOW - 29), name='192.168.1.251')
    # the first one notices late that the device is gone
    write(packet('Stop', 'a', stamp=NOW - 5))
    assert users()['192.168.1.7'] == 'INTERN\\max'


def test_only_checked_names(switch):
    write, users = switch
    # accounting alone says nothing: a device writes there what it likes
    write(packet('Start', 'a', user='boss'))
    assert users() == {}
    write(logon('', 'boss', 'PEAP'))
    assert users() == {}
    # the same device, now with the certificate
    write(logon('', 'boss', 'TLS', stamp=NOW - 10, name='max'))
    assert set(users().values()) == {'max'}
    assert radius.checked_name('TLS', '', 'boss', 'max@example.com', 'PC 1') == 'max@example.com'
    assert radius.checked_name('MD5', '', 'max', '', '') == 'max' and radius.checked_name('TTLS', '', 'boss', '', '') == ''


def test_no_persons(switch):
    write, users = switch
    write(logon('host/pc1.intern.example.com'), logon('PC2$', mac='00:1b:a9:11:22:02'))
    assert users() == {}
    write(logon('', '001ba9112202', '', mac='00:1b:a9:11:22:02'))
    assert users() == {}


def test_in_the_store(switch, store, monkeypatch, tmp_path):  # noqa: F811
    write, _ = switch
    write(logon(stamp=time.time()), day=time.time())
    monkeypatch.setattr(radius, 'FOLDER', str(tmp_path / 'radacct'))
    monkeypatch.setattr(radius, 'DEVICES', str(tmp_path / 'devices.json'))
    settings = {'enabled': True, 'local': False, 'radius': True, 'timeout': 480, 'ignore': []}
    cli.process(store, settings, [], apply=lambda: 'OK')
    assert {k: (v['user'], v['source']) for k, v in store.sessions().items()} == {'192.168.1.7': ('max', 'radius'), 'fd00::7': ('max', 'radius')}
    cli.process(store, dict(settings, radius=False), [], apply=lambda: 'OK')
    assert store.sessions() == {}


def test_install(tmp_path):
    calls = []

    def run(command, **_):
        calls.append(command)
        return SimpleNamespace(returncode=run.code, stdout='something\nError in line 3\n', stderr='')
    run.code = 0
    raddb = tmp_path / 'raddb'
    assert 'not installed' in radius.install(True, str(raddb), run) and radius.install(False, str(raddb), run) is None
    for x in ('policy.d', 'mods-enabled'):
        (raddb / x).mkdir(parents=True)
    (raddb / 'radiusd.conf').write_text('')
    # FreeRADIUS refuses: everything as before, no restart
    run.code = 1
    assert 'Error in line 3' in radius.install(True, str(raddb), run)
    assert calls == [radius.CHECK] and not list(raddb.glob('*/bergfried'))
    run.code = 0
    assert radius.install(True, str(raddb), run) == 'installed' and calls[-1] == radius.RESTART
    assert len(list(raddb.glob('*/bergfried'))) == 2
    calls.clear()
    assert radius.install(True, str(raddb), run) is None and not calls
    assert radius.install(False, str(raddb), run) == 'removed' and not list(raddb.glob('*/bergfried'))


def test_cleanup(tmp_path):
    folder = tmp_path / 'bergfried'
    folder.mkdir()
    for name, days in (('logon-1', 9), ('logon-2', 1), ('other', 9)):
        (folder / name).write_text('')
        os.utime(folder / name, (NOW - days * 86400,) * 2)
    radius.cleanup(str(tmp_path), NOW)
    assert sorted(x.name for x in folder.iterdir()) == ['logon-2', 'other']


# ---------------------------------------------------------------- the real server with the files of os-freeradius

class Space(dict):
    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


def space(data):
    return Space({k: space(v) if isinstance(v, dict) else v for k, v in data.items()})


class Helpers:
    def __init__(self, config):
        self.config = config

    def find(self, path):
        node = self.config
        for x in path.split('.'):
            node = node.get(x) if isinstance(node, dict) else None
        return node

    def exists(self, path):
        return self.find(path) is not None

    def toList(self, path, *_):
        return self.find(path) or []

    def __getattr__(self, _):
        return lambda *_: ''


def configure(base, vlan):
    """ the configuration of FreeRADIUS as os-freeradius writes it, with the paths of this test """
    shutil.copytree(DEBIAN, base)
    users = [Space(enabled='1', username=x, password='pw', passwordencryption='Cleartext-Password') for x in ('max', 'erika')]
    config = space({'OPNsense': {'freeradius': {
        'general': {'enabled': '1', 'vlanassign': vlan, 'log_destination': 'files'},
        'eap': {'default_eap_type': 'peap', 'default_eap_ttls_type': 'md5', 'tls_min_version': '1.2', 'tls_max_version': '1.2', 'elliptic_curve': 'prime256v1', 'enable_client_cert': '0'},
        'user': {'users': {'user': users}}}}})
    env = jinja2.Environment(extensions=['jinja2.ext.do'], trim_blocks=True)
    for line in open(os.path.join(PLUGIN, '+TARGETS')):
        source, target = line.strip().split(':/', 1)
        if source not in ('mods-enabled-eap', 'sites-enabled-default', 'sites-enabled-inner-tunnel', 'radiusd.conf', 'users'):
            continue
        text = env.from_string(open(os.path.join(PLUGIN, source)).read()).render(helpers=Helpers(config), **config)
        if source == 'radiusd.conf':
            for old, new in (('prefix = /usr/local', 'prefix = /usr'), ('${sysconfdir}/raddb', str(base)), ('logdir = /var/log', 'logdir = %s/log' % base),
                             ('${localstatedir}/run/${name}', '%s/run' % base), ('/usr/local/lib/freeradius-3*', '/usr/lib/freeradius')):
                assert old in text
                text = text.replace(old, new, 1)
        # there may be no IPv6 where the tests run
        text = re.sub(r'listen \{[^{}]*ipv6addr[^{}]*(\{[^{}]*\}[^{}]*)*\}', '', text)
        filename = base / target.split('raddb/')[1]
        if os.path.lexists(filename):
            os.remove(filename)
        filename.write_text(text)
    for x in ('log/radacct', 'run'):
        (base / x).mkdir(parents=True)
    certs = str(base / 'certs')

    def openssl(*args):
        subprocess.run(['openssl', *args], check=True, capture_output=True, cwd=certs)
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'key.pem', '-out', 'ca.pem', '-days', '9', '-subj', '/CN=radius')
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'user.key', '-out', 'user.csr', '-subj', '/CN=erika')
    openssl('x509', '-req', '-in', 'user.csr', '-CA', 'ca.pem', '-CAkey', 'key.pem', '-CAcreateserial', '-out', 'user.pem', '-days', '9')
    if not (base / 'certs/dh').exists():
        openssl('dhparam', '-dsaparam', '-out', 'dh', '2048')
    (base / 'certs/server.pem').write_text((base / 'certs/key.pem').read_text() + (base / 'certs/ca.pem').read_text())
    (base / 'clients.conf').write_text('client switch {\n ipaddr = 127.0.0.1\n secret = testing123\n}\n')


@pytest.mark.skipif(not all(shutil.which(x) for x in ('freeradius', 'radclient', 'eapol_test')) or not os.access(DEBIAN, os.R_OK) or not os.path.isdir(PLUGIN),
                    reason='needs FreeRADIUS, eapol_test and the plugins of OPNsense')
@pytest.mark.parametrize('vlan', ['0', '1'])
def test_real_server(tmp_path, monkeypatch, vlan):
    base = tmp_path / 'raddb'
    configure(base, vlan)
    monkeypatch.setattr(radius, 'CHECK', ['freeradius', '-C', '-lstdout', '-d', str(base)])
    monkeypatch.setattr(radius, 'RESTART', ['true'])
    assert radius.install(True, str(base)) == 'installed'
    server = subprocess.Popen(['freeradius', '-X', '-d', str(base)], stdout=open(tmp_path / 'out', 'w'), stderr=subprocess.STDOUT)
    acct, mac = str(base / 'log/radacct'), '02:00:00:00:00:%02x'

    def device(number, method, inner, outer, phase2='', password='pw', again=0):
        lines = ['key_mgmt=IEEE8021X', 'eap=%s' % method]
        if method == 'TLS':
            lines += ['identity="%s"' % outer, 'client_cert="%s/certs/user.pem"' % base, 'private_key="%s/certs/user.key"' % base]
        else:
            lines += ['identity="%s"' % inner, 'anonymous_identity="%s"' % outer, 'password="%s"' % password, 'phase2="%s"' % phase2]
        (tmp_path / 'client.conf').write_text('network={\n%s\n}\n' % '\n'.join(lines))
        done = subprocess.run(['eapol_test', '-c', str(tmp_path / 'client.conf'), '-s', 'testing123', '-M', mac % number, '-t', '8', '-r', str(again)], capture_output=True, text=True).stdout
        accept = done[done.rfind('(Access-Accept)'):] if '(Access-Accept)' in done else ''
        return done.strip().splitlines()[-1], re.findall(r"Attribute 1 \(User-Name\).*\n\s+Value: '(.*)'", accept)

    def user(number):
        return {x[1]: x[0] for x in radius.sessions(acct)}.get(mac % number)
    try:
        for _ in range(60):
            if 'Ready to process' in (tmp_path / 'out').read_text() or server.poll() is not None:
                break
            time.sleep(0.25)
        assert server.poll() is None, (tmp_path / 'out').read_text()[-1500:]
        assert device(1, 'PEAP', 'max', 'anonymous', 'auth=MSCHAPV2') == ('SUCCESS', ['max'])
        assert user(1) == 'max'
        # Erika knows her own password only, and shows the name of somebody else
        for number, (method, phase2) in enumerate((('PEAP', 'auth=MSCHAPV2'), ('PEAP', 'auth=GTC'), ('TTLS', 'auth=PAP'), ('TTLS', 'autheap=MSCHAPV2')), 2):
            assert device(number, method, 'erika', 'max', phase2) == ('SUCCESS', ['erika']), (method, phase2)
            assert user(number) == 'erika', (method, phase2)
        # the session is resumed, without the password
        assert device(6, 'PEAP', 'erika', 'max', 'auth=MSCHAPV2', again=1)[0] == 'SUCCESS'
        assert user(6) == 'erika' and len([x for x in open(os.path.join(acct, 'bergfried', os.listdir(acct + '/bergfried')[0])) if '02-00-00-00-00-06' in x]) == 2
        # the name in the certificate
        assert device(7, 'TLS', '', 'max')[0] == 'SUCCESS' and user(7) == 'erika'
        assert device(8, 'PEAP', 'max', 'max', 'auth=MSCHAPV2', 'wrong')[0] == 'FAILURE' and user(8) is None

        def account(state, name='max'):
            done = subprocess.run(['radclient', '-r', '1', '127.0.0.1', 'acct', 'testing123'], capture_output=True, text=True,
                                  input='User-Name = "%s"\nAcct-Status-Type = %s\nAcct-Session-Id = "7"\nCalling-Station-Id = "02-00-00-00-00-02"\nFramed-IP-Address = 192.168.1.44\n' % (name, state))
            assert done.returncode == 0, done.stdout + done.stderr
            time.sleep(1.1)
        account('Start')
        assert {'user': 'erika', 'address': '192.168.1.44', 'source': 'radius'} in radius.collect(acct, '/missing')
        account('Stop')
        assert user(2) is None and user(3) == 'erika'
    finally:
        server.terminate()
        server.wait()
