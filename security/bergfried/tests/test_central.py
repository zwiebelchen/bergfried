"""
Central management: the python side sends to web servers that use the original PHP classes of OPNsense.
"""
import base64
import http.server
import json
import os
import shutil
import ssl
import subprocess
import threading
import urllib.parse
import xml.etree.ElementTree as ET

import pytest

from test_compiler import HERE, SRC  # noqa: F401
from lib import central
from lib.central import Central, RemoteError, certificate

pytestmark = pytest.mark.skipif(not shutil.which('php') or not shutil.which('openssl') or not os.environ.get('OPNSENSE_CORE'), reason='PHP, openssl or OPNSENSE_CORE missing')
VERSION = ET.parse(os.path.join(SRC, 'mvc/app/models/OPNsense/Bergfried/Bergfried.xml')).findtext('version')
KEY, SECRET = 'k' * 30, 'geheim+/='


def uuid(n):
    return '00000000-0000-4000-8000-%012d' % n


def policy(n, name, interfaces='lan', network='any', action='block'):
    return ('<policy uuid="%s"><enabled>1</enabled><sequence>%d</sequence><name>%s</name><interfaces>%s</interfaces><network>%s</network><users/><schedule/>'
            '<entries>app:tiktok=%s</entries><log>1</log><safesearch/><urls/><ips/><ips_mode>protect</ips_mode><ips_exclude/><ips_off/></policy>' % (uuid(n), n, name, interfaces, network, action))


def config(policies='', extra='', interfaces=('wan', 'lan'), retention=30):
    return """<?xml version="1.0"?>
<opnsense><system><hostname>fw</hostname><domain>example.com</domain></system>
<interfaces>%s</interfaces><OPNsense>
  <Bergfried version="%s"><general><enabled>1</enabled></general><logging><retention>%d</retention><syslog>1</syslog><pass>0</pass></logging><security>
    %s
  </security><objects/><policies/></Bergfried>%s</OPNsense></opnsense>""" % (
        ''.join('<%s><if>vtnet%d</if><enable>1</enable><descr>%s</descr></%s>' % (x, i, x.upper(), x) for i, x in enumerate(interfaces)), VERSION, retention, policies, extra)


@pytest.fixture(scope='session')
def tree(tmp_path_factory):
    folder = tmp_path_factory.mktemp('opnsense')
    shutil.copytree(os.path.join(os.environ['OPNSENSE_CORE'], 'src', 'opnsense', 'mvc'), folder / 'mvc')
    shutil.copytree(os.path.join(SRC, 'mvc'), folder / 'mvc', dirs_exist_ok=True)
    shutil.copytree(os.path.join(SRC, '..', '..', '..', 'bergfried-htmlfilter', 'src', 'opnsense', 'mvc'), folder / 'mvc', dirs_exist_ok=True)
    # there is no configd here, and waiting for it takes long
    (folder / 'mvc/app/library/OPNsense/Core/Backend.php').write_text(
        '<?php namespace OPNsense\\Core; class Backend { public function __call($name, $arguments) { return "{}"; } }')
    return folder


class Remote:
    """ another firewall """
    def __init__(self, tree, folder, text):
        folder.mkdir()
        self.tree, self.folder, self.cut, self.calls, self.events = tree, folder, False, [], None
        (folder / 'config.xml').write_text(text)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'k.pem', '-out', 'c.pem', '-days', '2', '-subj', '/CN=x'], cwd=folder, check=True, capture_output=True)
        remote = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def handle(self):
                try:
                    super().handle()
                except OSError:
                    # only the certificate was read
                    pass

            def reply(self, code, data):
                text = json.dumps(data).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(text)))
                self.end_headers()
                self.wfile.write(text)

            def do_GET(self):
                remote.answer(self, {})

            def do_POST(self):
                remote.answer(self, dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode())))
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / 'c.pem', folder / 'k.pem')
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = 'https://127.0.0.1:%d' % self.server.server_address[1]

    def php(self, command, argument=''):
        out = subprocess.run(['php', os.path.join(HERE, 'remote_harness.php'), str(self.tree), str(self.folder), command, argument], capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except ValueError:
            raise AssertionError(out.stdout + out.stderr)

    def answer(self, handler, form):
        command = handler.path.rsplit('/', 1)[1]
        self.calls.append(command)
        if handler.headers['Authorization'] != 'Basic ' + base64.b64encode(('%s:%s' % (KEY, SECRET)).encode()).decode():
            return handler.reply(401, {})
        if command == 'status':
            return handler.reply(200, {'hostname': 'x', 'checks': {'failed': [{'name': 'DNS'}]}, 'summary': {'block': 5}, 'distribution': self.php('state')})
        if command == 'events':
            return handler.reply(200, self.events(int(form['after']))) if self.events else handler.reply(500, {})
        if command == 'confirm':
            if self.cut:
                return handler.reply(500, {})
            return handler.reply(200, {'status': 'ok' if self.php('confirm', form['id']) else 'failed'})
        (self.folder / 'data.json').write_text(form['data'])
        problems = self.php(command, str(self.folder / 'data.json'))
        handler.reply(200, {'status': 'failed' if problems and command == 'import' else 'ok', 'problems': problems})
        if command == 'import' and not problems:
            self.php('applied')

    def policies(self):
        return {x.findtext('name'): x for x in ET.parse(self.folder / 'config.xml').getroot().findall('./OPNsense/Bergfried/security/policy')}


@pytest.fixture()
def world(tree, tmp_path):
    remotes = []

    def build(policies, *others, parts='rules', maps=(), extra='', groups=(), approval=0, **more):
        if not remotes:
            remotes.extend(Remote(tree, tmp_path / ('r%d' % i), x) for i, x in enumerate(others))
        item = ''.join('<firewall uuid="f%d"><enabled>1</enabled><name>Branch %d</name><url>%s</url><key>%s</key><secret>%s</secret><fingerprint>%s</fingerprint><interfaces>%s</interfaces><groups>%s</groups></firewall>' % (
            i, i, x.url, KEY, SECRET, certificate(x.url), maps[i] if i < len(maps) else '', groups[i] if i < len(groups) else '') for i, x in enumerate(remotes))
        (tmp_path / 'config.xml').write_text(config(policies, extra + '<BergfriedCentral><parts>%s</parts><approval>%d</approval><firewalls>%s</firewalls></BergfriedCentral>' % (parts, approval, item), **more))
        return Central(str(tmp_path / 'state'), str(tmp_path / 'config.xml')), remotes
    yield build
    for x in remotes:
        x.server.shutdown()


def test_distribution(world, tmp_path):
    own = policy(900, 'Local')
    main, (a, b) = world(policy(1, 'Employees') + policy(2, 'Guests', network='lan'), config(own), config(interfaces=('wan', 'opt3')), maps=('', 'lan=opt3'))
    # looking changes nothing
    before = (a.folder / 'config.xml').read_text()
    assert [(x['name'], x['ok']) for x in main.check()] == [('Branch 0', True), ('Branch 1', True)] and (a.folder / 'config.xml').read_text() == before
    result = main.push('new', 'root', comment='first', pause=0)
    assert result == {'running': False, 'version': 'v1', 'done': True, 'groups': '*', 'results': [{'uuid': 'f%d' % i, 'name': 'Branch %d' % i, 'ok': True, 'problems': []} for i in (0, 1)]}
    # own policies stay, interfaces have the names of that firewall
    assert set(a.policies()) == {'Local', 'Employees', 'Guests'} and set(b.policies()) == {'Employees', 'Guests'}
    assert (b.policies()['Guests'].findtext('interfaces'), b.policies()['Guests'].findtext('network')) == ('opt3', 'opt3')
    assert a.policies()['Employees'].get('uuid') == uuid(1)
    status = main.status()
    assert not status['waiting'] and [(x['version'], x['current'], x['changed'], x['pending'], x['failed'], x['summary']) for x in status['firewalls']] == [
        ('v1', True, False, False, ['DNS'], {'block': 5})] * 2
    assert status['push']['done'] and oct((tmp_path / 'state' / 'central' / 'versions' / 'v1.json').stat().st_mode)[-3:] == '600'
    # one changed, one gone, one new
    main, _ = world(policy(1, 'Employees', action='allow') + policy(3, 'Servers'), maps=('', 'lan=opt3'))
    assert main.status()['waiting']
    text = main.diff('v1')['diff']
    assert '-security / "Employees" / entries = app:tiktok=block' in text and '+security / "Employees" / entries = app:tiktok=allow' in text
    assert main.push('new', pause=0)['version'] == 'v2' and set(a.policies()) == {'Local', 'Employees', 'Servers'}
    # somebody changes it there
    file = a.folder / 'config.xml'
    file.write_text(file.read_text().replace('tiktok=allow', 'tiktok=block', 1))
    assert [x['changed'] for x in main.status()['firewalls']] == [True, False]
    # back to the first version, the settings here stay
    assert main.push('v1', pause=0)['done'] and set(a.policies()) == {'Local', 'Employees', 'Guests'}
    assert [x['id'] for x in main.versions()] == ['v2', 'v1'] and [x['version'] for x in main.status()['firewalls']] == ['v1', 'v1']


def limited(n, name, groups):
    return policy(n, name).replace('<sequence>', '<firewalls>%s</firewalls><sequence>' % groups, 1)


def test_groups(world):
    rules = policy(1, 'Everybody') + limited(2, 'Hotels', 'Hotels') + limited(3, 'Two', 'Offices,Pilot')
    main, (a, b, c) = world(rules, config(), config(), config(), groups=('Hotels', 'Offices,Berlin', ''))
    # first to a few
    result = main.push('new', 'root', 'Hotels', pause=0)
    assert result['done'] and [x['name'] for x in result['results']] == ['Branch 0'] and not b.calls and not c.calls
    assert main.push('v1', 'root', pause=0)['done']
    assert (set(a.policies()), set(b.policies()), set(c.policies())) == ({'Everybody', 'Hotels'}, {'Everybody', 'Two'}, {'Everybody'})
    # there the policy counts without asking for groups, and nothing looks changed
    assert a.policies()['Hotels'].find('firewalls') is None
    status = main.status()
    assert [(x['groups'], x['current'], x['changed']) for x in status['firewalls']] == [(['Hotels'], True, False), (['Offices', 'Berlin'], True, False), ([], True, False)]
    assert status['groups'] == ['Berlin', 'Hotels', 'Offices']


def test_second_administrator(world):
    main, (a,) = world(policy(1, 'Employees'), config(), approval=1)
    assert main.push('new', 'anna', comment='x', pause=0)['waiting'] and main.push('v1', 'anna', pause=0)['waiting'] and main.push('v1', '', pause=0)['waiting']
    assert a.calls == [] and main.versions()[0].get('approved') is None
    assert main.push('v1', 'ben', pause=0)['done'] and set(a.policies()) == {'Employees'}
    assert main.versions()[0]['approved'] == 'ben'
    # approved is approved, also when it has to go fast
    assert main.push('v1', 'anna', pause=0)['done']
    # something else is not
    main, _ = world(policy(1, 'Other'), approval=1)
    assert main.push('new', 'anna', pause=0)['waiting'] and set(a.policies()) == {'Employees'}


def test_limited_policies_here(tmp_path):
    from lib.config import load_policy
    from test_compiler import render
    text = config(policy(1, 'Everybody') + limited(2, 'Hotels', 'Hotels') + limited(3, 'Two', 'Offices,Pilot'), '<BergfriedCentral><groups>Pilot</groups><firewalls><firewall uuid="x"><secret>s3cret</secret></firewall></firewalls></BergfriedCentral>')
    filename = render(tmp_path, text)
    assert 's3cret' not in open(filename).read()
    assert [(x['name'], x['enabled']) for x in load_policy(filename)['security']] == [('Everybody', True), ('Hotels', False), ('Two', True)]


@pytest.mark.parametrize('privilege, allowed, refused', [
    ('view', ['ui/bergfried/events', 'api/bergfried/events/search', 'api/bergfried/incidents/list', 'api/bergfried/service/report/24'],
     ['ui/bergfried/', 'api/bergfried/events/release', 'api/bergfried/incidents/close', 'api/bergfried/vulnerabilities/import', 'api/bergfried/settings/get', 'api/bergfried/quota/set']),
    ('central-distribute', ['ui/bergfried/central', 'api/bergfried/central/push', 'api/bergfried/central/status', 'api/bergfried/central/diff/v3'],
     ['api/bergfried/central/set', 'api/bergfried/central/getFirewall/x', 'api/bergfried/central/get_firewall/x', 'api/bergfried/central/addFirewall', 'api/bergfried/security/set'])])
def test_privileges(privilege, allowed, refused):
    import re
    acl = ET.parse(os.path.join(SRC, 'mvc/app/models/OPNsense/Bergfried/ACL/ACL.xml'))
    # as in ACL.php of OPNsense
    masks = [re.sub(r'([/&?])\.\*$', r'(\1.*)?', x.text.replace('.', r'\.').replace('*', '.*').replace('?', r'\?')) for x in acl.findall('./page-firewall-bergfried-%s/patterns/pattern' % privilege)]

    def may(url):
        return any(re.fullmatch(x, url) for x in masks)
    assert [x for x in allowed if not may(x)] == [] and [x for x in refused if may(x)] == []


def test_all_or_nobody(world):
    main, (a, b) = world(policy(1, 'Employees'), config(), config(policy(900, 'Employees')))
    before = (a.folder / 'config.xml').read_text(), (b.folder / 'config.xml').read_text()
    result = main.push('new', pause=0)
    assert not result['done'] and [x['ok'] for x in result['results']] == [True, False]
    assert result['results'][1]['problems'] and 'Employees, name' in result['results'][1]['problems'][0]
    assert ((a.folder / 'config.xml').read_text(), (b.folder / 'config.xml').read_text()) == before and 'import' not in a.calls


def test_unknown_interface(world):
    main, _ = world(policy(1, 'Employees', interfaces='opt9'), config())
    assert 'Employees, interfaces' in main.check()[0]['problems'][0]


def test_goes_back(world):
    main, (a,) = world(policy(1, 'Employees'), config(policy(900, 'Local')), parts='rules,protection', retention=99)
    before = a.policies()
    a.cut = True
    data = main.store('', '')
    main.firewalls[0].ask('import', data=main.data(data, main.firewalls[0]))
    assert set(a.policies()) == {'Local', 'Employees'} and '<retention>99' in (a.folder / 'config.xml').read_text() and a.php('state')['pending']
    # another transfer in between must not become the state to go back to
    main.firewalls[0].ask('import', data=main.data(data, main.firewalls[0]))
    assert a.php('rollback', '30') is False and a.php('rollback', '1000') is True
    assert set(a.policies()) == set(before) == {'Local'} and '<retention>30' in (a.folder / 'config.xml').read_text()
    state = a.php('state')
    assert not state['pending'] and state['id'] == '' and a.php('rollback', '1000') is False


def test_confirmation_only_when_applied(world):
    main, (a,) = world(policy(1, 'Employees'), config())
    (a.folder / 'd.json').write_text(main.data(main.store('', ''), main.firewalls[0]))
    assert a.php('import', str(a.folder / 'd.json')) == [] and a.php('confirm', 'v1') is False
    a.php('applied')
    assert a.php('confirm', 'v0') is False and a.php('confirm', 'v1') is True and not a.php('state')['pending']


def test_other_parts(world):
    version = ET.parse(os.path.join(SRC, '../../../bergfried-htmlfilter/src/opnsense/mvc/app/models/OPNsense/BergfriedHtmlFilter/Dlp.xml')).findtext('version')
    dlp = ('<BergfriedDlp version="%s"><enabled>1</enabled><limit>20</limit><rules><rule uuid="%s"><enabled>1</enabled><name>Customers</name><action>block</action><kinds>iban</kinds>'
           '<count>5</count><words/><patterns/><documents/><share>10</share><clients/><clients_exempt/><allowed/></rule></rules><documents/></BergfriedDlp>' % (version, uuid(50)))
    main, (a,) = world('', config(), parts='dlp,rules', extra=dlp)
    result = main.push('new', pause=0)
    assert result['done'], result
    assert ET.parse(a.folder / 'config.xml').findtext('./OPNsense/BergfriedDlp/rules/rule/name') == 'Customers'
    assert not main.status()['firewalls'][0]['changed']


def test_what_is_refused(world):
    main, (a,) = world(policy(1, 'Employees'), config())
    firewall = main.firewalls[0]
    good = json.loads(main.data(main.store('', ''), firewall))

    def check(**parts):
        return firewall.ask('check', data=json.dumps(dict(good, parts=parts)))['problems']
    xml = good['parts']['rules']['xml']
    assert check(rules=good['parts']['rules']) == []
    assert 'another version' in check(rules={'version': '0.0.1', 'xml': xml})[0]
    assert 'does not know' in check(system={'version': '1', 'xml': '<system/>'})[0]
    assert 'can not be read' in check(rules={'version': VERSION, 'xml': '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><Bergfried>&x;</Bergfried>'})[0]
    # what does not belong to the part is ignored
    more = xml.replace('<security>', '<general><enabled>0</enabled></general><security>')
    assert more != xml and firewall.ask('import', data=json.dumps(dict(good, parts={'rules': {'version': VERSION, 'xml': more}})))['status'] == 'ok'
    assert ET.parse(a.folder / 'config.xml').findtext('./OPNsense/Bergfried/general/enabled') == '1'


def test_connection(world):
    main, (a,) = world('', config())
    firewall = main.firewalls[0]
    firewall.secret = 'wrong'
    with pytest.raises(RemoteError, match='privilege'):
        firewall.ask('status')
    firewall.secret, firewall.fingerprint, a.calls[:] = SECRET, 'a' * 64, []
    with pytest.raises(RemoteError, match='another certificate'):
        firewall.ask('status')
    firewall.fingerprint = ''
    with pytest.raises(RemoteError, match='not trusted'):
        firewall.ask('status')
    # nobody else gets the key
    assert a.calls == []
    a.server.shutdown()
    a.server.server_close()
    assert main.push('new', pause=0)['results'][0]['ok'] is False


def test_versions_are_limited(world, monkeypatch):
    main, _ = world('')
    monkeypatch.setattr(central, 'KEEP', 3)
    for i in range(6):
        main.store('u', 'c%d' % i, {'rules': {'version': '1', 'xml': '<a>%d</a>' % i}})
    assert [x['id'] for x in main.versions()] == ['v6', 'v5', 'v4']


def test_both_sides_know_the_same_parts():
    text = open(os.path.join(SRC, 'mvc/app/models/OPNsense/Bergfried/Distribution.php')).read()
    model = ET.parse(os.path.join(SRC, 'mvc/app/models/OPNsense/Bergfried/Central.xml'))
    assert [x.tag for x in model.find('.//parts/OptionValues')] == list(central.PARTS)
    assert all("        '%s' => [" % x in text for x in central.PARTS)


def test_one_log(world, tmp_path):
    """ the events of all firewalls together, nothing twice, nothing lost when one was away """
    from lib.centrallog import CentralLog, remove
    from lib.events import EventStore, FIELDS
    main, (a, b) = world('', config(), config())
    now = 1.8e9
    stores = {}

    def put(name, *details, age=100):
        stores.setdefault(name, EventStore(str(tmp_path / (name + '.db')))).add([dict({x: None for x in FIELDS}, time=now - age, layer='dns', action='block', src='192.0.2.1', detail=x) for x in details])
    put('own', 'o1')
    put('a', 'a1', 'a2')
    put('b', 'b1', 'old', age=100)

    def answer(name, *limit):
        def events(after):
            store = EventStore(str(tmp_path / (name + '.db')))
            try:
                return store.after(after, *limit)
            finally:
                store.close()
        return events
    a.events, b.events = answer('a', 1), answer('b')
    (tmp_path / 'state').mkdir()
    log = CentralLog(str(tmp_path / 'state'))

    def seen():
        return sorted(log.db.execute('SELECT firewall, detail FROM events').fetchall())
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now)
    everything = [('Branch 0', 'a1'), ('Branch 0', 'a2'), ('Branch 1', 'b1'), ('Branch 1', 'old'), ('fw.example.com', 'o1')]
    assert seen() == everything and [(x['name'], x['problem']) for x in log.status()] == [('fw.example.com', ''), ('Branch 0', ''), ('Branch 1', '')]
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now)
    assert seen() == everything
    # one is away for a while
    b.events = None
    put('a', 'a3')
    put('b', 'b2')
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now)
    assert ('Branch 0', 'a3') in seen() and ('Branch 1', 'b2') not in seen() and [bool(x['problem']) for x in log.status()] == [False, False, True]
    b.events = answer('b')
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now)
    assert ('Branch 1', 'b2') in seen() and not any(x['problem'] for x in log.status())
    # installed again: its numbers begin at 1
    stores.pop('b').close()
    (tmp_path / 'b.db').unlink()
    put('b', 'fresh')
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now)
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now)
    assert ('Branch 1', 'fresh') in seen() and len(seen()) == 8
    # no longer than the own events
    log.fetch(main, str(tmp_path / 'own.db'), 30, now=now + 31 * 86400)
    assert seen() == []
    log.close()
    remove(str(tmp_path / 'state'))
    assert not list((tmp_path / 'state').glob('central_events*'))


def test_fields_may_be_called_command(monkeypatch):
    """ remote/lists has a field with this name """
    sent = []

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def close(self):
            pass

        def request(self, *args):
            sent.append(args)

        def getresponse(self):
            answer = type('Answer', (), {'status': 200})()
            answer.read = lambda size: b'{"wanted": []}'
            return answer
    monkeypatch.setattr(central.http.client, 'HTTPSConnection', Connection)
    firewall = central.Firewall(ET.fromstring('<firewall uuid="1"><name>B</name><url>https://192.0.2.1</url></firewall>'))
    assert firewall.ask('lists', timeout=5, command='offer', data='{}') == {'wanted': []}
    assert sent[0][1] == '/api/bergfried/remote/lists' and 'command=offer' in sent[0][2]
