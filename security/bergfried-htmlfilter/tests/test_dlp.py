"""
Data loss prevention: settings, reading of files, and uploads through a real Squid.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
import zlib

import pytest

from test_htmlfilter import CONFIG, CORE, ICAPD, SRC, Collector, NetworkResolver, _wait, compiler, env, load_policy, htmlfilter, proxy, render, render_policy  # noqa: F401

sys.path.insert(0, os.path.join(CORE, '..', 'bergfried-identity', 'tests'))
IBANS = 'DE89 3704 0044 0532 0130 00', 'AT61 1904 3002 3457 3201', 'NL91 ABNA 0417 1643 00'
RULES = """<BergfriedDlp><enabled>1</enabled><limit>5</limit><rules>
<rule uuid="r1"><enabled>1</enabled><name>Customers</name><action>block</action><kinds>iban,card</kinds><count>3</count><words>Projekt Titan

VS-NfD</words><patterns>KD-[0-9]{6}</patterns><documents>d1,gone</documents><share>20</share><clients>192.168.1.0/24</clients><allowed>*.Datev.de</allowed>
<users>group:Staff,device:printer</users><users_exempt>group:Accounting</users_exempt></rule>
<rule uuid="r2"><enabled>0</enabled><name>Off</name></rule></rules>
<documents><document uuid="d1"><name>Plan.docx</name><print>1:AAAAAAAA</print></document></documents></BergfriedDlp>"""


def docx(*paragraphs):
    """ Word cuts a text into several runs """
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('word/document.xml', '<?xml version="1.0"?><w:document><w:body>%s</w:body></w:document>' % ''.join(
            '<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>%s</w:t></w:r><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>' % (x[:7], x[7:]) for x in paragraphs))
        z.writestr('word/media/image1.png', b'\x89PNG' + os.urandom(2000))
    return out.getvalue()


def pdf(*lines):
    text = zlib.compress(('BT /F1 12 Tf 50 700 Td 14 TL ' + ' '.join('(%s) Tj T*' % x for x in lines) + ' ET').encode())
    objects = [b'<</Type/Catalog/Pages 2 0 R>>', b'<</Type/Pages/Kids[3 0 R]/Count 1>>',
               b'<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>',
               b'<</Length %d/Filter/FlateDecode>>stream\n' % len(text) + text + b'\nendstream',
               b'<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>']
    out, places = b'%PDF-1.4\n', []
    for i, x in enumerate(objects):
        places.append(len(out))
        out += b'%d 0 obj' % (i + 1) + x + b'endobj\n'
    start = len(out)
    return out + b'xref\n0 6\n0000000000 65535 f \n' + b''.join(b'%010d 00000 n \n' % x for x in places) + b'trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF' % start


def test_settings(env, monkeypatch):  # noqa: F811
    settings, _, tmp_path = env
    config = tmp_path / 'config.xml'
    monkeypatch.setattr(htmlfilter, 'CONFIG', str(config))
    config.write_text(CONFIG.replace('</OPNsense>', RULES + '</OPNsense>'))
    xml = CONFIG.replace('</OPNsense>', RULES + '</OPNsense>').replace('proxy,malware', 'proxy,malware,data')
    htmlfilter.apply(settings(xml))
    file = tmp_path / 'state' / 'dlp.json'
    assert oct(file.stat().st_mode)[-3:] == '600'
    data = json.loads(file.read_text())
    assert (data['limit'], data['required']) == (5 << 20, True)
    assert data['rules'] == [{'id': 'r1', 'users': True, 'users_exempt': True, 'name': 'Customers', 'block': True, 'kinds': ['iban', 'card'], 'count': 3, 'words': ['Projekt Titan', 'VS-NfD'],
                              'patterns': ['KD-[0-9]{6}'], 'documents': [{'name': 'Plan.docx', 'print': '1:AAAAAAAA'}], 'share': 20,
                              'clients': ['192.168.1.0/24'], 'clients_exempt': [], 'allowed': ['datev.de']}]
    # the words are nowhere where others can read them
    assert 'Titan' not in (tmp_path / 'state' / 'icapd.json').read_text() + render(xml, 'htmlfilter.json')
    policy = open(render_policy(tmp_path, xml.replace('<BergfriedTls>', '<BergfriedWaf><oidc_secret>geheim</oidc_secret><enabled>1</enabled></BergfriedWaf><BergfriedTls>'))).read()
    assert 'Titan' not in policy and 'geheim' not in policy and 'BergfriedDlp' in policy and 'BergfriedWaf' in policy
    assert 'Accounting' in policy
    # switched off
    config.write_text(CONFIG)
    htmlfilter.apply(settings(CONFIG))
    assert not file.exists() and json.loads((tmp_path / 'state' / 'icapd.json').read_text())['dlp'] == ''


@pytest.mark.parametrize('enabled', ['1', '0'])
def test_users(tmp_path, monkeypatch, enabled):
    """ from the settings to the addresses, also while the policies are switched off """
    class Logons:
        prefixes = ('user', 'group', 'device')
        where = {'group:Staff': '192.168.1.5/32', 'group:Accounting': '192.168.1.6/32', 'device:printer': '192.168.1.7'}

        def resolve(self, entries):
            return {self.where[x] for x in entries if x in self.where}, ['%s unknown' % x for x in entries if x not in self.where]
    monkeypatch.setattr(compiler, 'load_sources', lambda _: dict.fromkeys(Logons.prefixes, Logons()))
    monkeypatch.setenv('BERGFRIED_URL_RULES', str(tmp_path / 'url_rules.json'))
    output = tmp_path / 'html' / 'dlp_users.json'
    monkeypatch.setenv('BERGFRIED_DLP_USERS', str(output))
    xml = '<opnsense><OPNsense><Bergfried><general><enabled>%s</enabled></general></Bergfried>%s</OPNsense></opnsense>' % (enabled, RULES)

    def run(text=xml):
        filename = render_policy(tmp_path, text)
        compiler.compile_policy(filename, str(tmp_path / 'state'), dns_resolver=NetworkResolver({}))
        return load_policy(filename), json.loads(output.read_text())
    policy, result = run()
    assert result == {'r1': {'users': ['192.168.1.5/32', '192.168.1.7/32'], 'users_exempt': ['192.168.1.6/32'], 'notes': []}}
    # logons of these users matter
    from test_identity import cli
    assert cli.policy_entries(str(tmp_path / 'policy.json')) == [('device:printer', 'group:Staff'), ('group:Accounting',)]
    Logons.where = {}
    assert run()[1]['r1']['users'] == [] and any('none of the chosen' in x for x in run()[1]['r1']['notes'])
    # one rule or several, with and without users
    assert run(xml.replace('<rule uuid="r2"><enabled>0</enabled><name>Off</name></rule>', ''))[1].keys() == {'r1'}
    assert run(xml.replace('<BergfriedDlp><enabled>1', '<BergfriedDlp><enabled>0'))[1] == {}
    # the HTML filter follows users in the same way
    Logons.where = {'user:lars': '10.10.12.2'}
    html = '<BergfriedHtmlFilter><enabled>1</enabled><clients>10.0.0.0/8</clients><answer_clients>user:lars,192.168.1.0/24</answer_clients></BergfriedHtmlFilter></OPNsense>'
    result = run(xml.replace('</OPNsense>', html).replace('<BergfriedDlp><enabled>1', '<BergfriedDlp><enabled>0'))[1]
    assert result == {'html:answer_clients': {'users': ['10.10.12.2/32'], 'users_exempt': [], 'notes': []}}
    age = '<age_answers>1</age_answers><age_ack>%s</age_ack><age_clients>user:lars</age_clients></BergfriedHtmlFilter>'
    for ack in '01':
        assert ('html:age_clients' in run(xml.replace('</OPNsense>', html.replace('</BergfriedHtmlFilter>', age % ack)))[1]) == (ack == '1')
    run(xml.replace('</OPNsense>', html))
    assert ('user:lars',) in cli.policy_entries(str(tmp_path / 'policy.json'))
    assert run(xml.replace('</OPNsense>', html.replace('<enabled>1', '<enabled>0')))[1].keys() == {'r1'}


def test_squid():
    dlp = '<BergfriedDlp><enabled>1</enabled></BergfriedDlp></OPNsense>'
    alone = CONFIG.replace('<enabled>1</enabled><ads>', '<enabled>0</enabled><ads>').replace('</OPNsense>', dlp)
    text = render(alone, 'squid.conf')
    assert 'adaptation_access bergfried_data_req allow bergfried_html_src !CONNECT' in text and 'service_chain' not in text and 'html_req' not in text
    assert 'data-request bypass=on' in text and 'data-request bypass=off' in render(alone.replace('proxy,malware', 'data'), 'squid.conf')
    assert '="YES"' in render(alone, 'rc.conf.d')
    both = CONFIG.replace('</OPNsense>', dlp)
    text = render(both, 'squid.conf')
    assert 'adaptation_service_chain bergfried_html_req_chain bergfried_html_req bergfried_data_req\n' in text
    assert 'adaptation_access bergfried_html_req_chain allow bergfried_html_src !CONNECT\n' in text


@pytest.mark.skipif(not shutil.which('php') or not os.environ.get('OPNSENSE_CORE'), reason='PHP or OPNSENSE_CORE missing')
def test_model(tmp_path):
    """ the settings with the original classes of OPNsense """
    tree = tmp_path / 'opnsense'
    shutil.copytree(os.path.join(os.environ['OPNSENSE_CORE'], 'src', 'opnsense', 'mvc'), tree / 'mvc')
    shutil.copytree(os.path.join(SRC, 'mvc'), tree / 'mvc', dirs_exist_ok=True)
    (tmp_path / 'config.xml').write_text('<opnsense><OPNsense>%s</OPNsense></opnsense>' % RULES.replace(',gone', ''))
    harness = os.path.join(CORE, '..', 'bergfried-waf', 'tests', 'model_harness.php')

    def check(rule=None):
        result = subprocess.run(['php', harness, str(tree), str(tmp_path)] + ([json.dumps(rule)] if rule else []) + ([] if rule else ['']) +
                                ['OPNsense\\BergfriedHtmlFilter\\Dlp', 'rules.rule'], capture_output=True, text=True)
        try:
            return json.loads(result.stdout)
        except ValueError:
            raise AssertionError(result.stdout + result.stderr)
    # the switched off rule looks for nothing
    assert check()['stored'] == ['kinds']
    good = {'name': 'A', 'users': 'group:Staff,user:max', 'users_exempt': 'device:printer', 'kinds': 'iban,card', 'documents': 'd1', 'allowed': 'datev.de', 'clients': '192.168.1.0/24', 'patterns': 'KD-[0-9]{6}\n\\bX\\b'}
    for rule, wrong in ((good, []), (dict(good, patterns='('), ['patterns']), (dict(good, patterns='(?=a)b'), ['patterns']), (dict(good, patterns=r'(a)\1'), ['patterns']),
                        (dict(good, patterns='a*'), ['patterns']), (dict(good, clients='any'), ['clients']), (dict(good, documents='xx'), ['documents']), (dict(good, users='max'), ['users']), ({'name': 'B'}, ['kinds']),
                        (dict(good, name=''), ['name'])):
        assert check(rule)['new'] == wrong, rule
    # the page HTML filter takes addresses, networks and names
    for text, good in (('10.10.12.2,192.168.1.0/24,fd00::/8,::1,user:lars,group:Domain Users,device:00-1b-a9-11-22-33', True), ('lars', False), ('10.0.0', False), ('user:', False), ('any', False)):
        (tmp_path / 'config.xml').write_text('<opnsense><OPNsense><BergfriedHtmlFilter><answer_clients>%s</answer_clients></BergfriedHtmlFilter></OPNsense></opnsense>' % text)
        result = subprocess.run(['php', harness, str(tree), str(tmp_path), '', 'OPNsense\\BergfriedHtmlFilter\\HtmlFilter'], capture_output=True, text=True)
        assert json.loads(result.stdout)['stored'] == ([] if good else ['answer_clients']), (text, result.stderr)
    # the question about the age: somebody has to be chosen, single devices only, and it has to be confirmed
    for text, wrong in (('<age_clients>device:phone,user:lars,10.10.12.2</age_clients><age_ack>1</age_ack>', []), ('<age_clients>device:phone</age_clients>', ['age_ack']), ('<age_ack>1</age_ack>', ['age_clients']), ('<age_limit>21</age_limit><age_clients>device:phone</age_clients><age_ack>1</age_ack>', []), ('<age_limit>99</age_limit><age_clients>device:phone</age_clients><age_ack>1</age_ack>', ['age_limit']),
                        ('<age_clients>10.10.12.0/24</age_clients><age_ack>1</age_ack>', ['age_clients']), ('<age_clients>group:Staff</age_clients><age_ack>1</age_ack>', ['age_clients'])):
        (tmp_path / 'config.xml').write_text('<opnsense><OPNsense><BergfriedHtmlFilter><age_answers>1</age_answers>%s</BergfriedHtmlFilter></OPNsense></opnsense>' % text)
        result = subprocess.run(['php', harness, str(tree), str(tmp_path), '', 'OPNsense\\BergfriedHtmlFilter\\HtmlFilter'], capture_output=True, text=True)
        assert json.loads(result.stdout)['stored'] == wrong, (text, result.stderr)


needs_service = pytest.mark.skipif(not ICAPD, reason='BERGFRIED_ICAPD missing')


def read(name, data):
    return json.loads(subprocess.run([ICAPD, '-fingerprint', name], input=data, capture_output=True, timeout=60).stdout)


@needs_service
def test_same_text_in_every_format(tmp_path, monkeypatch):
    lines = ['Number %d of the plan says that we sell %d machines in town %d' % (i, i * 7, i * 13) for i in range(1, 30)]
    prints = {k: read(k, v).get('print') for k, v in {'a.txt': '\n'.join(lines).encode(), 'a.docx': docx(*lines), 'a.pdf': pdf(*lines)}.items()}
    assert prints['a.txt'] and prints['a.txt'] == prints['a.docx'] == prints['a.pdf']
    # files that nobody can read
    assert 'error' in read('x.png', b'\x89PNG' + bytes(100)) and 'error' in read('x.pdf', b'%PDF-1.4 broken')
    assert 'encrypted' in read('x.7z', b"7z\xbc\xaf\x27\x1c" + bytes(50))['error']
    # an archive that explodes
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('a.txt', b'0' * (200 << 20))
    started = time.time()
    read('bomb.zip', bomb.getvalue())
    assert time.time() - started < 5
    monkeypatch.setattr(htmlfilter, 'ICAPD', ICAPD)
    upload = '/tmp/bergfried_dlp_test%d' % os.getpid()
    with open(upload, 'wb') as handle:
        handle.write(docx(*lines))
    if os.geteuid() == 0:
        monkeypatch.setattr(htmlfilter, 'USER', 'root')
    assert htmlfilter.fingerprint(upload)['print'] == prints['a.txt'] and not os.path.exists(upload)
    assert 'error' in htmlfilter.fingerprint('/etc/passwd') and os.path.exists('/etc/passwd')


@needs_service
def test_files_of_real_programs():
    documents = pytest.importorskip('docx'), pytest.importorskip('openpyxl'), pytest.importorskip('pptx')
    canvas = pytest.importorskip('reportlab.pdfgen.canvas')
    text = ' '.join('Wort%d' % (i * 37 % 211) for i in range(80))
    out = {x: io.BytesIO() for x in ('docx', 'xlsx', 'pptx', 'pdf')}
    d = documents[0].Document()
    d.add_paragraph(text)
    d.save(out['docx'])
    w = documents[1].Workbook()
    w.active.append(text.split())
    w.save(out['xlsx'])
    p = documents[2].Presentation()
    p.slides.add_slide(p.slide_layouts[5]).shapes.title.text = text
    p.save(out['pptx'])
    c = canvas.Canvas(out['pdf'])
    for i in range(0, 80, 8):
        c.drawString(50, 700 - i * 3, ' '.join(text.split()[i:i + 8]))
    c.save()
    from collections import Counter
    prints = {k: read('a.' + k, v.getvalue()) for k, v in out.items()}
    assert all(x.get('print') for x in prints.values()), prints
    want = {read('a.txt', text.encode())['print']}
    assert prints['pdf']['print'] in want and Counter(x['words'] >= 80 for x in prints.values()) == {True: 4}


@pytest.mark.parametrize('proxy', ['alone', 'chained', 'inspected', 'strict'], indirect=True)
def test_uploads(proxy):  # noqa: F811
    folder = proxy.folder

    def send(path='/upload', *args):
        return proxy.get('news.example', path, 'document', *args)

    def events():
        file = folder / 'dlp_events.jsonl'
        return [json.loads(x) for x in file.read_text().splitlines()] if file.exists() else []
    text = '\n'.join(IBANS)
    for name, data in {'list.csv': text.encode(), 'list.docx': docx(*IBANS), 'list.pdf': pdf(*IBANS), 'wide.txt': text.encode('utf-16')}.items():
        (folder / name).write_bytes(data)
        before = len(events())
        headers, body = send('/upload', '-F', 'file=@%s' % (folder / name), '-H', 'Accept-Language: de')
        assert ' 403' in headers.split('\r\n')[0] and 'Übertragung gestoppt' in body.decode() and 'Customers' in body.decode(), (name, headers)
        found = events()[before:]
        assert [(x['rule'], x['what'], x['file'], x['blocked']) for x in found] == [('Customers', '3 IBAN', name, True)]
    assert 'DE89' not in (folder / 'dlp_events.jsonl').read_text().replace(' ', '')
    # typed into a page, and packed by the browser
    assert ' 403' in send('/upload', '-H', 'Content-Type: application/json', '--data-binary', json.dumps({'message': json.dumps({'a': text})}))[0].split('\r\n')[0]
    # two are not enough, and what may pass arrives as it was sent
    body = ('ä' + '\n'.join(IBANS[:2])).encode() * 3
    (folder / 'two').write_bytes(body)
    headers, answer = send('/echo', '--data-binary', '@%s' % (folder / 'two'))
    assert ' 200' in headers.split('\r\n')[0] and answer == body
    # only reported
    before = len(events())
    assert send('/echo', '-d', 'a=Projekt+Titan')[1] == b'a=Projekt+Titan'
    assert [(x['rule'], x['blocked'], x['host']) for x in events()[before:]] == [('Project', False, 'news.example')]
    # larger than the limit
    big = os.urandom(6 << 20)
    (folder / 'big').write_bytes(big)
    headers, answer = send('/echo', '--data-binary', '@%s' % (folder / 'big'), '-H', 'Expect:')
    strict = proxy.mode in ('strict', 'waiting')
    assert answer == big if not strict else ' 403' in headers.split('\r\n')[0]


@pytest.mark.parametrize('proxy', ['alone'], indirect=True)
def test_users_come_and_go(proxy):  # noqa: F811
    rules = json.loads((proxy.folder / 'dlp.json').read_text())
    rules['rules'] = [{'id': 'r1', 'name': 'Staff', 'block': True, 'words': ['geheim'], 'users': True}]

    def blocked():
        return ' 403' in proxy.get('news.example', '/upload', 'empty', '-d', 'geheim')[0].split('\r\n')[0]
    members = proxy.folder / 'dlp_users.json'
    (proxy.folder / 'dlp.json').write_text(json.dumps(rules))
    time.sleep(6)
    assert not blocked()
    members.write_text('{"r1": {"users": ["127.0.0.1/32"], "users_exempt": []}}')
    assert _wait(blocked)
    members.write_text('{"r1": {"users": [], "users_exempt": []}}')
    assert _wait(lambda: not blocked())


def test_uploads_when_the_service_fails(proxy):  # noqa: F811
    proxy.stop_filter()
    assert proxy.get('news.example', '/upload', 'empty', '-d', 'abc')[1] == b'3'


def test_events(tmp_path):
    (tmp_path / 'collect_state.json').write_text('{"initialized": true}')
    file = tmp_path / 'dlp.jsonl'
    file.write_text(json.dumps({'time': 5, 'src': '192.168.1.5', 'host': 'up.example', 'rule': 'Customers', 'what': '3 IBAN', 'file': 'a.csv', 'blocked': True}) + '\nx\n')
    collector = Collector(str(tmp_path), {'policies': []}, {}, {}, dlp_events=str(file))
    event, = collector.dlp()
    assert (event['layer'], event['action'], event['policy'], event['detail']) == ('dlp', 'block', 'Customers', '3 IBAN in a.csv')
