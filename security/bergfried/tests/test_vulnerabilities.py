"""
Reports of vulnerability scanners: reading them, catalogue of the CISA, rules of the intrusion prevention
"""
import io
import json
import os

import pytest

from test_ips import CONFIG, NAMES, env  # noqa: F401
from lib import vulnerabilities as v
from lib.events import Collector

RESULT = '''<result id="1"><name>%s</name><host>%s<asset asset_id="x"/><hostname>%s</hostname></host><port>445/tcp</port>
<nvt oid="1.3.6"><name>x</name><cvss_base>9.8</cvss_base><solution type="VendorFix">Install the update.</solution><refs>%s<ref type="url" id="https://example.com/CVE-1999-0001"/></refs></nvt>
<threat>High</threat><severity>%s</severity></result>'''
GREENBONE = '<get_reports_response status="200"><report id="a"><report id="b"><host><ip>192.168.50.20</ip></host><host><ip>192.168.50.99</ip></host><results>%s</results></report></report></get_reports_response>' % ''.join((
    RESULT % ('SMB hole', '192.168.50.20', 'files', '<ref type="cve" id="CVE-2017-0144"/><ref type="cve" id="CVE-2017-0145"/>', '9.8'),
    RESULT % ('SMB hole', '192.168.50.20', 'files', '<ref type="cve" id="CVE-2017-0144"/><ref type="cve" id="CVE-2017-0145"/>', '9.8'),
    RESULT % ('Old library', '192.168.50.20', '', '<ref type="cve" id="CVE-2020-1111"/>', '5.0'),
    RESULT % ('Uptime &lt;script&gt;', '192.168.50.20', '', '', '0.0')))
KEV = {'CVE-2017-0144': True, 'CVE-2021-44228': False}


@pytest.fixture
def work(env, monkeypatch):  # noqa: F811
    run, tmp_path = env
    calls = []

    def go(xml=CONFIG):
        return run(xml)
    monkeypatch.setattr(v.Vulnerabilities.refresh, '__defaults__', (None, lambda: (calls.append(1), (KEV, ''))[1]))
    go()
    return v.Vulnerabilities(str(tmp_path / 'state'), rules_file=os.environ['BERGFRIED_IPS_RULES']), tmp_path, go, calls


def report(tmp_path, text, name='r.report'):
    (tmp_path / name).write_text(text)
    return str(tmp_path / name)


def test_greenbone(work):
    vuln, tmp_path, _, calls = work
    assert vuln.report()['hosts'] == []
    assert vuln.import_file(report(tmp_path, GREENBONE)) == {'devices': 2, 'findings': 2}
    data = vuln.report()
    assert data['kev']['count'] == 2 and calls == [1]
    first, clean = data['hosts']
    assert (first['address'], first['name'], first['exploited'], first['worst']) == ('192.168.50.20', 'files', 1, 9.8)
    assert clean['address'] == '192.168.50.99' and clean['findings'] == []
    smb, old = first['findings']
    assert smb['exploited'] == ['CVE-2017-0144'] and smb['ransomware'] and smb['cves'] == ['CVE-2017-0144', 'CVE-2017-0145']
    assert old['cover'] == 'none' and old['exploited'] == []
    # the next report replaces what was known about this device, the others stay; the catalogue is loaded once a day
    vuln.import_file(report(tmp_path, 'IP;CVEs;CVSS;NVT Name\n192.168.50.20;CVE-2020-1111;5,0;Old library\n'))
    assert {x['address']: len(x['findings']) for x in vuln.report()['hosts']} == {'192.168.50.20': 1, '192.168.50.99': 0} and calls == [1]
    vuln.forget('192.168.50.20')
    assert len(vuln.hosts()) == 1
    vuln.forget()
    assert vuln.hosts() == {}


def cover(vuln):
    return {x['address']: [(y['title'], y['cover']) for y in x['findings']] for x in vuln.report()['hosts']}


def test_rules(work):
    """ the server network has a policy with rules for servers, another network has none """
    vuln, tmp_path, go, _ = work
    text = 'IP,CVE,Name,Severity\n%s'
    vuln.import_file(report(tmp_path, text % '192.168.50.20,CVE-2017-0144,SMB,High\n172.31.0.9,CVE-2017-0144,SMB,High\n'))
    active = cover(vuln)
    assert active['172.31.0.9'] == [('SMB', 'available')]
    assert active['192.168.50.20'][0][1] in ('alert', 'block')
    lines = [x for x in open(os.environ['BERGFRIED_IPS_RULES']) if 'cve,2017-0144' in x]
    assert lines and active['192.168.50.20'][0][1] == ('block' if any(x.startswith('drop') for x in lines) else 'alert')


def test_dhcp(work):
    """ the device has another address today """
    vuln, tmp_path, _, _ = work
    device = {'name': 'nas', 'addresses': ['192.168.50.20'], 'last': 1, 'first': 1, 'maker': '', 'interface': 'dmz'}
    path = tmp_path / 'state' / 'devices.json'
    path.write_text(json.dumps({'devices': {'00:11:32:00:00:01': device}}))
    vuln.import_file(report(tmp_path, 'IP,CVE\n192.168.50.20,CVE-2017-0144\n'))
    path.write_text(json.dumps({'devices': {'00:11:32:00:00:01': dict(device, addresses=['192.168.50.77'])}}))
    host = vuln.report()['hosts'][0]
    assert (host['address'], host['scanned'], host['name']) == ('192.168.50.77', '192.168.50.20', 'nas')
    sid = 2000030
    assert vuln.marks()(sid, ['192.168.50.77']) == ['CVE-2017-0144'] and vuln.marks()(sid, ['192.168.50.20', '9.9.9.9']) == []


def test_mark_at_the_event(work, tmp_path):
    vuln, _, _, _ = work
    vuln.import_file(report(tmp_path, 'IP,CVE\n192.168.50.20,CVE-2017-0144\n'))
    line = {'timestamp': '2026-12-23T15:00:00.000000+0100', 'event_type': 'alert', 'src_ip': '9.9.9.9', 'dest_ip': '192.168.50.20', 'dest_port': 445, 'proto': 'TCP',
            'alert': {'signature_id': 2000030, 'signature': 'ET EXPLOIT Server hole', 'action': 'blocked', 'severity': 1}}
    (tmp_path / 'eve.json').write_text(json.dumps(line) + '\n' + json.dumps(dict(line, dest_ip='192.168.50.21')) + '\n')
    (tmp_path / 'state' / 'collect_state.json').write_text('{"initialized": true}')
    details = [x['detail'] for x in Collector(str(tmp_path / 'state'), {'policies': [], 'security': []}, {}, eve_log=str(tmp_path / 'eve.json')).eve()]
    assert details == ['ET EXPLOIT Server hole (2000030) - this device has this hole: CVE-2017-0144', 'ET EXPLOIT Server hole (2000030)']


@pytest.mark.parametrize('text,message', [('<html><body/></html>', 'no report'), ('<report><results>', 'damaged'), ('a,b\n1,2\n', 'columns'), ('IP,CVE\nx,y\n', 'no line')])
def test_other_files(work, tmp_path, text, message):
    vuln, _, _, _ = work
    os.makedirs(vuln.spool)
    report(tmp_path / 'state/vulnerabilities/spool', text)
    answer = vuln.import_spool()
    assert answer[0]['status'] == 'failed' and message in answer[0]['message'], answer
    assert os.listdir(vuln.spool) == [] and vuln.hosts() == {}


def test_entities(work, tmp_path):
    """ a report must not make the firewall read its own files """
    vuln, _, _, _ = work
    bad = '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + GREENBONE.replace('SMB hole', '&x;')
    try:
        vuln.import_file(report(tmp_path, bad))
    except ValueError:
        pass
    assert 'root:' not in json.dumps(vuln.hosts())


def test_other_scanners():
    nessus = 'Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Solution\n1,CVE-2021-44228,10.0,Critical,10.0.0.5,tcp,8080,"Log4j, remote","Update\nnow"\n'
    host = v.read_csv(nessus)['10.0.0.5']
    assert host['findings'] == [{'title': 'Log4j, remote', 'severity': 10.0, 'port': '8080', 'cves': ['CVE-2021-44228'], 'solution': 'Update\nnow'}]
    assert v._severity('high') == 8.0 and v._severity('7,5') == 7.5 and v._severity('?') == 0
    assert v.cves('cve-2021-44228, CVE_2020_12345 2019-1') == ['CVE-2020-12345', 'CVE-2021-44228']


def test_catalogue(monkeypatch):
    good = json.dumps({'vulnerabilities': [{'cveID': 'CVE-2020-%d' % x, 'knownRansomwareCampaignUse': 'Known' if x == 1000 else 'Unknown'} for x in range(1000, 1200)]}).encode()
    answers = {'one': b'<html>', 'two': good}
    monkeypatch.setattr(v.urllib.request, 'urlopen', lambda request, timeout: io.BytesIO(answers[request.full_url.split('//')[1]]))
    found, problem = v.download_kev(('http://one', 'http://two'))
    assert len(found) == 200 and found['CVE-2020-1000'] and not found['CVE-2020-1001'] and problem == ''
    found, problem = v.download_kev(('http://one',))
    assert found is None and 'http://one' in problem
