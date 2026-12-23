"""
Cloud services: catalog, settings, rules through a real Squid, the table of what is used
"""
import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest

from test_htmlfilter import CONFIG, CORE, SRC, Collector, NetworkResolver, _wait, compiler, env, load_policy, htmlfilter, proxy, render, render_policy  # noqa: F401

RULE = '<rule uuid="%s"><enabled>%s</enabled><sequence>%d</sequence><name>%s</name><services>%s</services><activity>%s</activity><limit_mb>%d</limit_mb><action>%s</action><users>%s</users></rule>'
RULES = '<BergfriedCloud><enabled>1</enabled><approved>dropbox,github</approved><min_kb>100</min_kb><rules>' + ''.join(RULE % x for x in (
    ('r1', '1', 20, 'Everybody', 'unapproved', 'upload', 0, 'block', ''), ('r2', '1', 10, 'Bosses', 'kind_storage', 'upload', 5, 'allow', 'group:Bosses,10.0.0.0/24'),
    ('r3', '0', 1, 'Off', 'all', 'use', 0, 'block', ''))) + '</rules></BergfriedCloud></OPNsense>'
XML = CONFIG.replace('</OPNsense>', RULES)


@pytest.fixture(autouse=True)
def catalog(monkeypatch):
    monkeypatch.setattr(htmlfilter, 'CLOUD', os.path.join(SRC, 'data', 'bergfried', 'htmlfilter', 'cloud.json'))


def test_catalog():
    data = htmlfilter.cloud_catalog()
    domains = [x for v in data['services'].values() for x in v['domains']]
    assert len(domains) == len(set(domains)) and all(x == x.lower() and '.' in x and not x.startswith(('http', '.')) for x in domains)
    assert {x['kind'] for x in data['services'].values()} == set(data['kinds'])
    model = ET.parse(os.path.join(SRC, 'mvc', 'app', 'models', 'OPNsense', 'BergfriedHtmlFilter', 'Cloud.xml')).getroot()
    assert {x.tag for x in model.find('items/approved/OptionValues')} == set(data['services'])
    assert {x.tag for x in model.find('items/rules/rule/services/OptionValues')} == set(data['services']) | {'all', 'unapproved'} | {'kind_' + x for x in data['kinds']}


def test_settings(env):  # noqa: F811
    settings, _, tmp_path = env
    chosen = settings(XML)
    rules = chosen['cloud']['rules']
    assert [x['name'] for x in rules] == ['Bosses', 'Everybody']
    assert rules[0]['networks'] == ['10.0.0.0/24'] and rules[0]['users'] and rules[0]['limit'] == 5 << 20 and set(rules[0]['services']) >= {'dropbox', 'mega'} and 'gmail' not in rules[0]['services']
    assert 'gmail' in rules[1]['services'] and not {'dropbox', 'github'} & set(rules[1]['services'])
    htmlfilter.apply(chosen)
    config = json.loads((tmp_path / 'state' / 'icapd.json').read_text())
    data = json.loads(open(config['cloud']).read())
    assert data['domains']['dropboxapi.com'] == 'dropbox' and data['min'] == 100 << 10 and len(data['rules']) == 2
    htmlfilter.apply(settings(CONFIG))
    assert json.loads((tmp_path / 'state' / 'icapd.json').read_text())['cloud'] == ''
    # one rule is no list in the settings
    single = '<BergfriedCloud><enabled>1</enabled><rules>%s</rules></BergfriedCloud></OPNsense>' % (RULE % ('r1', '1', 1, 'One', 'gmail', 'use', 0, 'report', ''))
    assert [x['services'] for x in settings(CONFIG.replace('</OPNsense>', single))['cloud']['rules']] == [['gmail']]


def test_only_cloud():
    """ also without the HTML filter, the data loss prevention and the intrusion prevention """
    alone = XML.replace('<enabled>1</enabled><ads>', '<enabled>0</enabled><ads>')
    assert 'data-request' in render(alone, 'squid.conf') and '="YES"' in render(alone, 'rc.conf.d')


def test_users(tmp_path, monkeypatch):
    class Logons:
        def resolve(self, entries):
            return {'192.168.1.5/32'}, []
    monkeypatch.setattr(compiler, 'load_sources', lambda _: dict.fromkeys(('user', 'group', 'device'), Logons()))
    monkeypatch.setenv('BERGFRIED_URL_RULES', str(tmp_path / 'url_rules.json'))
    monkeypatch.setenv('BERGFRIED_DLP_USERS', str(tmp_path / 'users.json'))
    filename = render_policy(tmp_path, '<opnsense><OPNsense><Bergfried><general><enabled>1</enabled></general></Bergfried>%s</opnsense>' % RULES)
    compiler.compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
    assert json.loads((tmp_path / 'users.json').read_text()) == {'cloud:r2': {'users': ['192.168.1.5/32'], 'users_exempt': [], 'notes': []}}


def test_status(env, monkeypatch):  # noqa: F811
    settings, _, tmp_path = env
    chosen = settings(XML)
    htmlfilter.apply(chosen)
    now = 40 * 86400 + 5
    used = {'requests': 9, 'uploads': 2, 'bytes': 5000, 'blocked': 1, 'last': now - 5}
    (tmp_path / 'state' / 'stats' / 'cloud_usage.json').write_text(json.dumps({'40': {'mega': {'10.0.0.5': used}}, '39': {'mega': {'10.0.0.5': used, '10.0.0.6': used}, 'gone': {'10.0.0.5': used}}, '1': {'box': {'10.0.0.5': used}}}))
    (tmp_path / 'tls_status.json').write_text('{"active": true}')
    monkeypatch.setattr(htmlfilter, 'load_users', lambda: {'10.0.0.5': {'user': 'lars'}})
    result = htmlfilter.cloud_status(chosen, now=now, is_running=True, names=[('www.DROPBOX.com.', '10.0.0.7', now - 9), ('notdropbox.com', '10.0.0.7', now), ('up.mega.co.nz', '10.0.0.5', now)])
    assert result['active'] and result['notes'] == ['Bosses: the users are not known yet: press Apply']
    assert [(x['id'], x['uploads'], x['bytes'], x['blocked'], x['client_count'], x['approved']) for x in result['services']] == [('mega', 6, 15000, 3, 2, False), ('dropbox', 0, 0, 0, 1, True)]
    assert [(x['client'], x['user'], x['bytes'], x['dns']) for x in result['services'][0]['clients']] == [('10.0.0.5', 'lars', 10000, False), ('10.0.0.6', '', 5000, False)]
    assert result['services'][1]['clients'][0]['dns']


@pytest.mark.parametrize('proxy', ['alone', 'chained'], indirect=True)
def test_through_squid(proxy):  # noqa: F811
    folder = proxy.folder
    settings = {'domains': {'news.example': 'news', 'ads.example/upload/drive': 'drive'}, 'min': 100000, 'events': str(folder / 'cloud_events.jsonl'), 'usage': str(folder / 'cloud_usage.json'),
                'rules': [{'id': 'a', 'name': 'No <files>', 'services': ['news'], 'upload': True, 'action': 'block'}, {'id': 'b', 'name': 'Seen', 'services': ['news'], 'action': 'report', 'users': True}]}
    (folder / 'cloud.json').write_text(json.dumps(settings))
    (folder / 'file.bin').write_bytes(b'x' * 6000)

    def upload(*args):
        headers, body = proxy.get('news.example', '/upload', 'document', *args)
        return ' 403' in headers.split('\r\n')[0], body
    assert _wait(lambda: upload('-F', 'file=@%s' % (folder / 'file.bin'))[0])
    blocked, body = upload('-F', 'file=@%s' % (folder / 'file.bin'), '-H', 'Accept-Language: de')
    assert blocked and 'Hochladen gesperrt' in body.decode() and 'No &lt;files&gt;' in body.decode()
    # reading, and what a page tells its server
    assert ' 200' in proxy.get('news.example', '/')[0].split('\r\n')[0]
    assert upload('-H', 'Content-Type: application/json', '-d', '{"a": 1}') == (False, b'8')
    assert upload('-H', 'Content-Type: application/json', '--data-binary', 'x' * 120000)[0]
    events = [json.loads(x) for x in (folder / 'cloud_events.jsonl').read_text().splitlines()]
    assert all(x['rule'] == 'No <files>' and x['blocked'] and x['upload'] and x['service'] == 'news' for x in events) and events[-1]['size'] == 120000
    # any use, for one user, one line for many requests
    (folder / 'dlp_users.json').write_text('{"cloud:b": {"users": ["127.0.0.1/32"]}}')
    assert _wait(lambda: proxy.get('news.example', '/') and '"Seen"' in (folder / 'cloud_events.jsonl').read_text())
    for _ in range(3):
        proxy.get('news.example', '/')
    assert (folder / 'cloud_events.jsonl').read_text().count('"Seen"') == 1


def test_events(tmp_path):
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    file = tmp_path / 'cloud.jsonl'
    file.write_text(json.dumps({'time': 5, 'src': '10.0.0.5', 'host': 'www.dropbox.com', 'service': 'dropbox', 'rule': 'No', 'upload': True, 'size': 3145728, 'blocked': True}) + '\nx\n' +
                    json.dumps({'time': 6, 'src': '10.0.0.5', 'host': 'x', 'service': 'poe', 'rule': 'AI', 'upload': False, 'size': 0, 'blocked': False}) + '\n')
    one, two = Collector(str(tmp_path), {'policies': []}, {}, {}, cloud_events=str(file)).cloud()
    assert (one['layer'], one['action'], one['policy'], one['detail']) == ('cloud', 'block', 'No', 'upload to dropbox, 3.0 MB')
    assert (two['action'], two['detail']) == ('alert', 'use of poe')


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE'), reason='PHP or OPNSENSE_CORE missing')
def test_model(tmp_path):
    tree = tmp_path / 'opnsense'
    shutil.copytree(os.path.join(os.environ['OPNSENSE_CORE'], 'src', 'opnsense', 'mvc'), tree / 'mvc')
    shutil.copytree(os.path.join(SRC, 'mvc'), tree / 'mvc', dirs_exist_ok=True)
    (tmp_path / 'config.xml').write_text('<opnsense><OPNsense>%s</opnsense>' % RULES)
    harness = os.path.join(CORE, '..', 'bergfried-waf', 'tests', 'model_harness.php')
    good = {'name': 'A', 'services': 'kind_ai,dropbox,unapproved', 'users': 'user:max,10.0.0.0/8,fd00::1'}
    for rule, wrong in ((good, []), (dict(good, services=''), ['services']), (dict(good, services='nothing'), ['services']), (dict(good, users='max'), ['users']), (dict(good, name=''), ['name']), (dict(good, action='x'), ['action'])):
        result = subprocess.run(['php', harness, str(tree), str(tmp_path), json.dumps(rule), 'OPNsense\\BergfriedHtmlFilter\\Cloud', 'rules.rule'], capture_output=True, text=True)
        answer = json.loads(result.stdout)
        assert (answer['stored'], answer['new']) == ([], wrong), (rule, result.stderr)
