"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Which device has which hole, and does the intrusion prevention cover it?

    The holes come from the report of a scanner: XML of Greenbone (OpenVAS), or a CSV
    file with the columns address and CVE, as most scanners write it. Bergfried does
    not scan and needs no password of the scanner: somebody uploads the report, or the
    scanner sends it with an API key.

    What it adds: whether criminals use the hole (catalogue of the CISA, public
    domain), whether a rule of the intrusion prevention for this CVE blocks at this
    device, and a mark at every event where an attack meets a device with that hole.
"""
import csv
import io
import ipaddress
import json
import os
import re
import time
import urllib.request
import xml.etree.ElementTree as ElementTree

from . import devices
from .ips import Archive, RULES_FILE, group_of, inside, original_sid

KEV_URLS = ('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json')
CVE = re.compile(r'CVE[-_ ]?((?:19|20)\d\d)[-_](\d{4,7})', re.I)
KEEP = 90 * 86400
MAX_SIZE = 128 << 20
MAX_HOSTS = 5000
MAX_FINDINGS = 1000
# names of the columns: Greenbone, Nessus, Qualys, Rapid7 and what people write by hand
COLUMNS = {'address': ('ip', 'ip address', 'host', 'address', 'asset ip address', 'adresse'), 'name': ('hostname', 'dns', 'fqdn', 'asset names'),
           'cves': ('cves', 'cve', 'cve id', 'vulnerability cve ids'), 'title': ('nvt name', 'name', 'title', 'vulnerability title', 'plugin name'),
           'severity': ('cvss', 'cvss v3.0 base score', 'cvss base', 'severity score', 'vulnerability cvss score', 'cvss v2.0 base score', 'severity'),
           'port': ('port', 'service port'), 'solution': ('solution', 'vulnerability solution')}
WORDS = {'critical': 9.5, 'high': 8.0, 'medium': 5.0, 'low': 2.0}


def cves(text):
    return sorted({'CVE-%s-%s' % x for x in CVE.findall(text or '')})


def _address(text):
    try:
        return str(ipaddress.ip_address((text or '').strip()))
    except ValueError:
        return None


def _severity(text):
    text = str(text or '').strip().lower()
    try:
        return max(0.0, min(10.0, float(text.replace(',', '.'))))
    except ValueError:
        return WORDS.get(text, 0.0)


def _text(node, path):
    return (node.findtext(path) or '').strip()


def read_xml(handle):
    """ report of Greenbone, as download of the web interface or answer of GMP """
    hosts = {}
    for _, node in ElementTree.iterparse(handle):
        if node.tag == 'result':
            address = _address(_text(node, 'host'))
            nvt = node.find('nvt')
            if address and nvt is not None:
                found = ' '.join([x.get('id', '') for x in nvt.iter('ref') if x.get('type', '').lower().startswith('cve')] + [_text(nvt, 'cve')])
                hosts.setdefault(address, {'name': '', 'findings': []})
                hosts[address]['name'] = _text(node, 'host/hostname') or hosts[address]['name']
                hosts[address]['findings'].append({
                    'title': _text(node, 'name') or _text(nvt, 'name'), 'severity': _severity(_text(node, 'severity') or _text(nvt, 'cvss_base')),
                    'port': _text(node, 'port'), 'cves': cves(found), 'solution': _text(nvt, 'solution')})
            node.clear()
        elif node.tag == 'host' and node.find('ip') is not None:
            # also those without any finding: they are clean now
            address = _address(_text(node, 'ip'))
            if address:
                hosts.setdefault(address, {'name': '', 'findings': []})
    return hosts


def read_csv(text):
    first = text.lstrip('\ufeff\r\n').split('\n', 1)[0]
    separator = max(',;\t', key=first.count)
    rows = csv.reader(io.StringIO(text.lstrip('\ufeff\r\n')), delimiter=separator)
    names = [x.strip().lower() for x in next(rows, [])]
    where = {k: next((names.index(x) for x in options if x in names), None) for k, options in COLUMNS.items()}
    if where['address'] is None or where['cves'] is None:
        raise ValueError('a CSV file needs the columns "IP" and "CVE"')
    hosts = {}
    for row in rows:
        def value(key):
            return row[where[key]].strip() if where[key] is not None and where[key] < len(row) else ''  # noqa: B023
        address = _address(value('address'))
        if address:
            host = hosts.setdefault(address, {'name': '', 'findings': []})
            host['name'] = value('name') or host['name']
            host['findings'].append({'title': value('title'), 'severity': _severity(value('severity')), 'port': value('port'),
                                     'cves': cves(value('cves')), 'solution': value('solution')})
    return hosts


def read_report(filename):
    """ :return: {address: {'name', 'findings': [{'title', 'severity', 'port', 'cves', 'solution'}]}} """
    if os.path.getsize(filename) > MAX_SIZE:
        raise ValueError('the report is larger than %d MB' % (MAX_SIZE >> 20))
    with open(filename, 'rb') as handle:
        start = handle.read(512).lstrip(b'\xef\xbb\xbf \t\r\n')
        handle.seek(0)
        if start.startswith(b'<'):
            try:
                hosts = read_xml(handle)
            except ElementTree.ParseError as exc:
                raise ValueError('this XML file is damaged (%s)' % exc)
            if not hosts:
                raise ValueError('this is no report of Greenbone, or it is empty')
        else:
            hosts = read_csv(handle.read().decode('utf-8', 'replace'))
            if not hosts:
                raise ValueError('no line with an IP address')
    if len(hosts) > MAX_HOSTS:
        raise ValueError('more than %d devices' % MAX_HOSTS)
    for host in hosts.values():
        # notes of the scanner without a hole behind them are left out
        best = {}
        for x in host['findings']:
            if x['cves'] or x['severity'] >= 4:
                best.setdefault((x['title'], x['port'], tuple(x['cves'])), dict(x, title=x['title'][:200], port=x['port'][:40], solution=x['solution'][:400]))
        host['findings'] = sorted(best.values(), key=lambda x: -x['severity'])[:MAX_FINDINGS]
        host['name'] = host['name'][:100]
    return hosts


def _write(filename, data):
    os.makedirs(os.path.dirname(filename), mode=0o750, exist_ok=True)
    with open(filename + '.tmp', 'w') as handle:
        json.dump(data, handle)
    os.chmod(filename + '.tmp', 0o600)
    os.replace(filename + '.tmp', filename)


def _read(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def download_kev(urls=KEV_URLS):
    problem = ''
    for url in urls:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'Bergfried'}), timeout=30) as answer:
                data = json.loads(answer.read(64 << 20))
            found = {x['cveID'].upper(): x.get('knownRansomwareCampaignUse') == 'Known' for x in data['vulnerabilities']}
            if len(found) > 100:
                return found, ''
            problem = '%s: not the catalogue' % url
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            problem = '%s: %s' % (url, exc)
    return None, problem


class Vulnerabilities:
    def __init__(self, state_dir, rules_file=None):
        self.state_dir = state_dir
        self.rules_file = rules_file or os.environ.get('BERGFRIED_IPS_RULES', RULES_FILE)
        self.base = os.path.join(state_dir, 'vulnerabilities')
        self.spool = os.path.join(self.base, 'spool')

    def hosts(self):
        return _read(os.path.join(self.base, 'hosts.json')).get('hosts') or {}

    def save(self, hosts):
        _write(os.path.join(self.base, 'hosts.json'), {'hosts': hosts})

    def import_file(self, filename, now=None):
        """ what the report says about a device replaces what was known about it; the other devices stay """
        now = now or time.time()
        found = read_report(filename)
        known = devices.by_address(self.state_dir)
        hosts = {k: v for k, v in self.hosts().items() if now - v['time'] < KEEP}
        for address, host in found.items():
            hosts[address] = dict(host, time=now, mac=(known.get(address) or {}).get('mac', ''))
        self.save(hosts)
        self.refresh(now=now)
        return {'devices': len(found), 'findings': sum(len(x['findings']) for x in found.values())}

    def import_spool(self, now=None):
        result = []
        try:
            names = sorted(x for x in os.listdir(self.spool) if x.endswith('.report'))
        except OSError:
            names = []
        for name in names:
            filename = os.path.join(self.spool, name)
            try:
                result.append(dict(self.import_file(filename, now), status='ok'))
            except (ValueError, OSError, csv.Error) as exc:
                result.append({'status': 'failed', 'message': str(exc)})
            finally:
                os.unlink(filename)
        return result

    def refresh(self, now=None, download=download_kev):
        """ once a day: which holes are used by criminals; after every import: the rules for these holes """
        now = now or time.time()
        wanted = {c for host in self.hosts().values() for x in host['findings'] for c in x['cves']}
        if not wanted:
            return
        filename = os.path.join(self.base, 'kev.json')
        kev = _read(filename)
        if now - kev.get('tried', 0) > 82800:
            found, problem = download()
            kev = {'tried': now, 'error': problem, 'time': now if found else kev.get('time', 0), 'cves': found if found else kev.get('cves') or {}}
            _write(filename, kev)
        archive, rules = Archive(self.state_dir), {}
        key = [str(archive.version()) if archive.available() else '', sorted(wanted)]
        if _read(os.path.join(self.base, 'rules.json')).get('key') == key:
            return
        if archive.available():
            for rule in archive.rules():
                if rule.cve and rule.usable:
                    for cve in cves(rule.options.replace('cve,', 'cve-')):
                        if cve in wanted:
                            rules.setdefault(cve, []).append(rule.sid)
        _write(os.path.join(self.base, 'rules.json'), {'rules': rules, 'time': now, 'key': key})

    def active_rules(self, sids):
        """ :return: {original sid: [(networks, blocks, only for some users)]} of the compiled policies """
        groups = _read(os.path.join(self.state_dir, 'ips.json')).get('groups') or []
        result = {}
        if not sids or not groups:
            return result
        try:
            with open(self.rules_file) as handle:
                for line in handle:
                    match = re.search(r'\bsid:(\d+);', line)
                    sid = original_sid(int(match.group(1))) if match else None
                    if sid in sids and group_of(int(match.group(1))) < len(groups) and 'flowbits:noalert;' not in line:
                        group = groups[group_of(int(match.group(1)))]
                        result.setdefault(sid, []).append((group['networks'], line.startswith(('drop', 'reject')), bool(group.get('members'))))
        except OSError:
            pass
        return result

    def addresses(self, address, host, known):
        """ where the device is today: with DHCP it may have moved since the scan """
        return (known.get(host.get('mac')) or {}).get('addresses') or [address]

    def report(self, now=None):
        now = now or time.time()
        hosts, kev = self.hosts(), _read(os.path.join(self.base, 'kev.json'))
        rules = _read(os.path.join(self.base, 'rules.json')).get('rules') or {}
        active = self.active_rules({s for x in rules.values() for s in x})
        known = (devices.load(self.state_dir) or {}).get('devices', {})
        rows, exploited = [], kev.get('cves') or {}
        for address, host in hosts.items():
            if now - host['time'] >= KEEP:
                continue
            where = self.addresses(address, host, known)
            findings = []
            for finding in host['findings']:
                cover = 'none'
                for sid in {s for c in finding['cves'] for s in rules.get(c, [])}:
                    here = [b for nets, b, some in active.get(sid, []) if not some and any(inside(a, nets) for a in where)]
                    state = 'block' if any(here) else 'alert' if here else 'available'
                    cover = max(cover, state, key=('none', 'available', 'alert', 'block').index)
                used = [c for c in finding['cves'] if c in exploited]
                findings.append(dict(finding, cover=cover, exploited=used, ransomware=any(exploited[c] for c in used)))
            findings.sort(key=lambda x: (not x['exploited'], x['cover'] == 'block', -x['severity']))
            device = known.get(host.get('mac')) or {}
            rows.append({'address': where[0], 'scanned': address, 'name': host['name'] or device.get('name', ''), 'time': host['time'], 'findings': findings,
                         'worst': max([x['severity'] for x in findings] or [0]), 'exploited': sum(bool(x['exploited']) for x in findings),
                         'open': sum(x['cover'] != 'block' for x in findings if x['cves'])})
        rows.sort(key=lambda x: (-x['exploited'], -x['worst'], -len(x['findings'])))
        return {'hosts': rows, 'kev': {'time': kev.get('time', 0), 'count': len(exploited), 'error': kev.get('error', '')}, 'now': now}

    def marks(self):
        """ :return: function (original sid, addresses) -> [CVE] that such a device really has """
        rules = _read(os.path.join(self.base, 'rules.json')).get('rules') or {}
        by_sid, holes = {}, {}
        for cve, sids in rules.items():
            for sid in sids:
                by_sid.setdefault(sid, set()).add(cve)
        if by_sid:
            known = (devices.load(self.state_dir) or {}).get('devices', {})
            for address, host in self.hosts().items():
                for where in self.addresses(address, host, known):
                    holes.setdefault(where, set()).update(c for x in host['findings'] for c in x['cves'])
        return lambda sid, addresses: sorted({c for a in addresses for c in by_sid.get(sid, set()) & holes.get(a, set())})

    def forget(self, address=None):
        hosts = self.hosts() if address else {}
        hosts.pop(address, None)
        self.save(hosts)
