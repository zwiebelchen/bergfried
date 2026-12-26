#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    TLS inspection (os-bergfried-tls): prepare what the Squid web proxy
    (os-squid, unmodified) and pf need.

        tls.py apply    write sources table, firewall settings, no-bump list
        tls.py update   refresh the categories of the no-bump list
        tls.py status   print the last result
        tls.py refused  programs that did not accept the certificate of the firewall

    The redirect rules (rdr to the intercept ports of Squid) and the QUIC
    block are registered by bergfried_tls_firewall() from tls_rules.json.
"""
import ipaddress
import grp
import json
import os
import re
import stat
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tls_exceptions import Exceptions, parse as parse_exceptions, resolve  # noqa: E402
from lib.backends.dns import NetworkResolver  # noqa: E402

SETTINGS = os.environ.get('BERGFRIED_TLS_SETTINGS', '/usr/local/etc/bergfried/tls.json')
STATE_DIR = os.environ.get('BERGFRIED_STATE_DIR', '/var/db/bergfried')
ACL_FILE = os.environ.get('BERGFRIED_TLS_ACL', '/usr/local/etc/squid/bergfried_nobump.acl')
DATA_DIR = os.environ.get('BERGFRIED_TLS_DATA', '/usr/local/opnsense/data/bergfried/tls')
TABLE = 'bergfried_tls_src'
REFUSED_LOG = os.environ.get('BERGFRIED_TLS_REFUSED', '/var/log/squid/bergfried_refused.log')
REFUSED_DAYS = 7
SQUID_DIR = os.environ.get('BERGFRIED_TLS_SQUID_DIR', '/usr/local/etc/squid')
BROWSERS_SEEN = os.environ.get('BERGFRIED_TLS_BROWSERS_SEEN', '/var/log/squid/bergfried_browsers.json')
SQUID_GROUP = os.environ.get('BERGFRIED_TLS_SQUID_GROUP', 'squid')
FILE_TYPES = {
    'executables': (['exe', 'msi', 'msix', 'msp', 'scr', 'com', 'pif', 'cpl', 'dll', 'sys', 'appx', 'apk', 'dmg',
                     'pkg', 'deb', 'rpm', 'jar', 'elf', 'bin', 'run'],
                    ['application/x-msdownload', 'application/x-dosexec', 'application/x-msi',
                     'application/x-ms-installer', 'application/vnd.microsoft.portable-executable',
                     'application/x-executable', 'application/vnd.android.package-archive',
                     'application/x-apple-diskimage', 'application/java-archive']),
    'scripts': (['bat', 'cmd', 'ps1', 'psm1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'lnk', 'reg', 'scf',
                 'inf'],
                ['application/x-bat', 'application/x-ms-shortcut', 'application/hta']),
    'macros': (['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'ppsm', 'sldm'],
               ['application/vnd.ms-word.document.macroenabled.12', 'application/vnd.ms-excel.sheet.macroenabled.12',
                'application/vnd.ms-powerpoint.presentation.macroenabled.12']),
    'images': (['iso', 'img', 'vhd', 'vhdx'],
               ['application/x-iso9660-image', 'application/x-raw-disk-image']),
    'archives': (['zip', 'rar', '7z', 'cab', 'ace', 'arj', 'gz', 'tgz', 'bz2', 'xz'],
                 ['application/zip', 'application/x-zip-compressed', 'application/vnd.rar', 'application/x-rar',
                  'application/x-7z-compressed', 'application/vnd.ms-cab-compressed']),
}


def squid_permissions():
    """ Squid runs as an own user and has to read its configuration. configd creates directories with
        umask 027 and files with the mode of their directory: whoever comes first, our templates or
        the ones of os-squid, leaves something behind that only root can read. The group of the
        directories passes on to new files (FreeBSD).
        :return: number of corrected files and directories
    """
    try:
        gid = grp.getgrnam(SQUID_GROUP).gr_gid
    except KeyError:
        return 0
    if os.geteuid() != 0 or not os.path.isdir(SQUID_DIR):
        return 0
    changed = 0
    for base, dirs, files in os.walk(SQUID_DIR):
        for filename in [base] + [os.path.join(base, x) for x in files]:
            try:
                info = os.lstat(filename)
                if stat.S_ISLNK(info.st_mode):
                    continue
                mode = stat.S_IMODE(info.st_mode)
                wanted = mode | (0o050 if stat.S_ISDIR(info.st_mode) else 0o040)
                if info.st_gid != gid:
                    os.chown(filename, -1, gid)
                if wanted != mode:
                    os.chmod(filename, wanted)
                changed += info.st_gid != gid or wanted != mode
            except FileNotFoundError:
                continue
    return changed


def _csv(value):
    return [x.strip() for x in (value or '').split(',') if x.strip()]


def _write_atomic(filename, content, mode=None):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, filename)


def _read(filename):
    try:
        with open(filename) as handle:
            return handle.read()
    except (OSError, ValueError):
        return None


MICROSOFT = ['login.microsoftonline.com', 'login.microsoft.com', 'login.windows.net']
PRIVATE = ['login.live.com']
GOOGLE = ['accounts.google.com']
# Microsoft: the sign-in of devices uses certificates and must not be decrypted
DEVICES = ['device.login.microsoftonline.com', 'enterpriseregistration.windows.net']
PROTECTIONS = ('proxy', 'malware', 'attacks', 'urls', 'data')


def load_settings(filename=SETTINGS):
    try:
        with open(filename) as handle:
            raw = json.load(handle) or {}
    except (OSError, ValueError):
        raw = {}
    tls = raw.get('tls') or {}
    proxy = raw.get('proxy') or {}
    return {
        'enabled': tls.get('enabled') == '1',
        'legal_ack': tls.get('legal_ack') == '1',
        'interfaces': _csv(tls.get('interfaces')),
        'sources': _csv(tls.get('sources')),
        'exclude_sources': _csv(tls.get('exclude_sources')),
        'bypass_categories': _csv(tls.get('bypass_categories')),
        'bypass_pinned': tls.get('bypass_pinned', '1') == '1',
        'exceptions': parse_exceptions(tls.get('exceptions')),
        'browsers_only': _csv(tls.get('browsers_only')),
        'bypass_domains': [x.lower().lstrip('*.').rstrip('.') for x in _csv(tls.get('bypass_domains'))],
        # sign-in pages that have to be decrypted, so that Squid can say which organisations are permitted
        'signin': (MICROSOFT if _csv(tls.get('ms_tenants')) and tls.get('ms_context') else []) + (PRIVATE if tls.get('ms_private') == '1' else []) +
                  (GOOGLE if _csv(tls.get('google_domains')) else []),
        'http': tls.get('http', '1') == '1',
        'block_filetypes': [x for x in _csv(tls.get('block_filetypes')) if x in FILE_TYPES],
        'cicap': raw.get('cicap') or {},
        'clamav': raw.get('clamav') or {},
        'block_quic': tls.get('block_quic', '1') == '1',
        # what passes when it fails, the page asks for the opposite
        'fail_open': [x for x in PROTECTIONS if x not in _csv(tls.get('fail_closed'))],
        'interface_config': raw.get('interfaces') or {},
        'proxy': {
            'installed': bool(proxy.get('installed')),
            'enabled': proxy.get('enabled') == '1',
            'interfaces': _csv(proxy.get('interfaces')),
            'port': str(proxy.get('port') or '3128'),
            'sslbumpport': str(proxy.get('sslbumpport') or '3129'),
            'sslbump': proxy.get('sslbump') == '1',
            'sslurlonly': proxy.get('sslurlonly') == '1',
            'transparent': proxy.get('transparent') == '1',
            'certificate': proxy.get('certificate') or '',
            'icap': proxy.get('icap') == '1',
            'icap_response': proxy.get('icap_response') or '',
        },
    }


def proxy_problems(settings):
    """ what keeps the Squid plugin from intercepting and decrypting """
    proxy = settings['proxy']
    if not proxy['installed']:
        return ['the web proxy (os-squid) is not installed']
    problems = []
    if not proxy['enabled']:
        problems.append('the web proxy is disabled (Services: Squid Web Proxy: Administration)')
    if not proxy['transparent']:
        problems.append('"Enable Transparent HTTP proxy" is off in the web proxy')
    if not proxy['sslbump']:
        problems.append('"Enable SSL inspection" is off in the web proxy')
    if not proxy['certificate']:
        problems.append('no CA selected for SSL inspection in the web proxy')
    return problems


def proxy_notes(settings):
    proxy = settings['proxy']
    notes = []
    if proxy['sslurlonly']:
        notes.append('"Log SNI information only" is on in the web proxy: connections are only logged, not decrypted')
    for name in proxy['interfaces']:
        address = (settings['interface_config'].get(name) or {}).get('ipaddr') or ''
        try:
            public = ipaddress.ip_address(address).is_global
        except ValueError:
            continue
        if public:
            notes.append('the web proxy listens on the public address %s, not needed for TLS inspection: clear "Proxy interfaces" '
                         '(Services: Squid Web Proxy: Forward Proxy)' % address)
    return notes


def malware_scan(settings):
    """ state of the malware scan chain Squid -> c-icap -> ClamAV: (active, notes) """
    notes = []
    cicap = settings['cicap']
    clamav = settings['clamav']
    if cicap.get('installed') and clamav.get('installed') and cicap.get('enabled') != '1' and clamav.get('enabled') != '1' and \
            not settings['proxy']['icap']:
        # nobody asked for it, one line is enough
        return False, ['downloads are not scanned for malware (page TLS inspection: Set up the malware scan now)']
    if not cicap.get('installed'):
        notes.append('malware scanning: install os-c-icap and os-clamav')
    elif cicap.get('enabled') != '1' or cicap.get('clamav') != '1':
        notes.append('malware scanning: enable c-icap and its ClamAV scanning (Services: C-ICAP)')
    if cicap.get('installed') and not clamav.get('installed'):
        notes.append('malware scanning: install os-clamav')
    elif clamav.get('installed') and clamav.get('enabled') != '1':
        notes.append('malware scanning: enable ClamAV (Services: ClamAV)')
    if cicap.get('installed') and not settings['proxy']['icap']:
        notes.append('malware scanning: enable ICAP in the web proxy (Forward Proxy: ICAP Settings, '
                     'response URL icap://[::1]:1344/avscan)')
    return not notes, notes


def file_type_lists(settings):
    """ Squid ACL contents: (name regexes, MIME types) """
    extensions = []
    mimes = []
    for key in settings['block_filetypes']:
        extensions.extend(FILE_TYPES[key][0])
        mimes.extend(FILE_TYPES[key][1])
    regex = ['\\.%s(\\?.*)?$' % x for x in sorted(set(extensions))]
    return regex, ['^%s$' % x.replace('.', '\\.').replace('+', '\\+') for x in sorted(set(mimes))]


def source_entries(settings, resolver):
    """ pf table entries: sources (or the networks of the interfaces) and negated exceptions """
    entries = []
    notes = []
    for value in settings['sources'] or settings['interfaces']:
        resolved = resolver.resolve(value)
        if resolved is None:
            notes.append('%s has no network at the moment (VPN not running?)' % value if value in settings['interface_config']
                         else 'source "%s" can not be translated' % value)
            continue
        entries.extend(resolved)
    for value in settings['exclude_sources']:
        resolved = resolver.resolve(value)
        if resolved is None:
            notes.append('exception "%s" can not be translated' % value)
            continue
        entries.extend('!%s' % x for x in resolved)
    seen = set()
    result = []
    for entry in entries:
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    return result, notes


def _valid_domain(value):
    return bool(value) and len(value) < 254 and all(c.isalnum() or c in '.-_' for c in value) and '.' in value


def bypass_list(settings, providers=None, update=False):
    """ domains never decrypted, as ssl::server_name entries (".example.com") """
    domains = set()
    notes = []
    if settings['bypass_pinned']:
        try:
            with open(os.path.join(DATA_DIR, 'pinned.txt')) as handle:
                domains.update(x.strip().lower() for x in handle if x.strip() and not x.startswith('#'))
        except OSError:
            notes.append('list of applications with certificate pinning missing')
    if settings['signin']:
        domains.difference_update(settings['signin'])
        domains.update(DEVICES)
    domains.update(settings['bypass_domains'])
    if settings['bypass_categories']:
        provider = (providers or {}).get('category')
        if provider is None:
            notes.append('categories need os-bergfried-webfilter, they are not excluded')
        else:
            for key in settings['bypass_categories']:
                if update and hasattr(provider, 'store'):
                    # same download (and minimum interval) as for category policies
                    module = sys.modules[type(provider).__module__]
                    provider.store.refresh(key, module.URL % key, module.parse_ut1(key))
                resolution = provider.resolve(key)
                if resolution is None:
                    notes.append('unknown category %s' % key)
                    continue
                notes.extend(resolution.warnings)
                for item in resolution.domain_files:
                    try:
                        with open(item['path']) as handle:
                            domains.update(x.strip().lower().lstrip('*.') for x in handle if x.strip())
                    except OSError:
                        notes.append('unable to read category %s' % key)
    entries = sorted(x for x in domains if _valid_domain(x))
    # ".example.com" covers example.com and all subdomains; drop entries already covered
    covered = set(entries)
    result = []
    for entry in entries:
        parts = entry.split('.')
        if any('.'.join(parts[i:]) in covered for i in range(1, len(parts) - 1)):
            continue
        result.append('.' + entry)
    for name in settings['signin']:
        parts = name.split('.')
        hidden = [x for x in ('.'.join(parts[i:]) for i in range(len(parts))) if x in covered]
        if hidden:
            notes.append('%s is never decrypted because of the exception %s: accounts of other organisations are not refused there' % (name, hidden[0]))
    return result, notes


def load_category_provider():
    try:
        from lib.providers import load_providers
        return load_providers({'policies': [], 'extensions': {}}, STATE_DIR)
    except Exception:  # core without providers package
        return {}


def apply(settings, resolver=None, providers=None, update=False):
    resolver = resolver or NetworkResolver(settings['interface_config'])
    problems = []
    notes = []
    if settings['enabled'] and not settings['legal_ack']:
        problems.append('confirm the legal notes on the settings page first')
    if settings['enabled']:
        problems += proxy_problems(settings)
        notes += proxy_notes(settings)
        if not settings['interfaces']:
            problems.append('select at least one interface')
    entries, source_notes = source_entries(settings, resolver) if settings['enabled'] else ([], [])
    notes += source_notes
    if settings['enabled'] and not [x for x in entries if not x.startswith('!')]:
        problems.append('no network to inspect')
    active = settings['enabled'] and not problems

    acl, acl_notes = bypass_list(settings, providers if providers is not None else load_category_provider(),
                                 update) if settings['enabled'] else ([], [])
    notes += acl_notes
    acl_content = '# AUTOGENERATED by Bergfried, DO NOT EDIT\n' + ''.join('%s\n' % x for x in acl)
    acl_changed = _read(ACL_FILE) != acl_content
    if acl_changed:
        _write_atomic(ACL_FILE, acl_content)

    table_file = os.path.join(STATE_DIR, 'tls_src.txt')
    _write_atomic(table_file, ''.join('%s\n' % x for x in entries))
    rules = {
        'active': active,
        'table': TABLE,
        'table_file': table_file,
        'interfaces': settings['interfaces'] if active else [],
        'https_port': settings['proxy']['sslbumpport'],
        'http_port': settings['proxy']['port'],
        'http': settings['http'],
        'block_quic': settings['block_quic'],
        # lib/health.py takes the redirection away while the web proxy does not answer
        'fail_open': 'proxy' in settings['fail_open'],
    }
    rules_file = os.path.join(STATE_DIR, 'tls_rules.json')
    rules_content = json.dumps(rules, indent=2)
    rules_changed = _read(rules_file) != rules_content
    if rules_changed:
        _write_atomic(rules_file, rules_content)
    status = {
        # can the button on the page help?
        'proxy_ready': not proxy_problems(settings) and not settings['proxy']['sslurlonly'],
        'updated': time.strftime('%Y-%m-%d %H:%M:%S'),
        'enabled': settings['enabled'],
        'active': active,
        'problems': problems,
        'notes': notes,
        'sources': len([x for x in entries if not x.startswith('!')]),
        'exceptions': len([x for x in entries if x.startswith('!')]),
        'bypass': len(acl),
        'fail_open': settings['fail_open'],
        # for the test of the malware scan in lib/health.py
        'icap_response': settings['proxy']['icap_response'] if settings['proxy']['icap'] else '',
        'acl_changed': acl_changed,
        'rules_changed': rules_changed,
    }
    # blocked file types (squid include, only with entries)
    regex, mimes = file_type_lists(settings)
    squid_files = {
        'bergfried_src.acl': [x for x in entries if not x.startswith('!')] or ['0.0.0.0/32'],
        'bergfried_filetypes.acl': regex or ['^$nothing'],
        'bergfried_mimetypes.acl': mimes or ['^$nothing'],
    }
    for name, lines in squid_files.items():
        content = ''.join('%s\n' % x for x in lines)
        filename = os.path.join(SQUID_DIR, name)
        if _read(filename) != content:
            _write_atomic(filename, content)
            status['acl_changed'] = True
    status['restart'] = prepare_browsers(settings['browsers_only'] if active else [])
    # not only the tables: the rules name them
    if Exceptions(settings['exceptions'] if active else {}, STATE_DIR).prepare():
        status['rules_changed'] = True
    squid_permissions()
    scan_active, scan_notes = malware_scan(settings) if settings['enabled'] else (False, [])
    status['malware_scan'] = scan_active
    status['notes'].extend(scan_notes)
    status['blocked_types'] = len(regex)
    _write_atomic(os.path.join(STATE_DIR, 'tls_status.json'), json.dumps(status, indent=2))
    return status


def squid_runs_with(name):
    """ :return: is this the configuration of the running Squid? True when none runs """
    try:
        text = subprocess.run(['ps', '-axww', '-o', 'args='], capture_output=True, text=True, errors='replace', check=False).stdout
    except OSError:
        return True
    running = [x for x in text.splitlines() if re.match(r'(\S*/)?squid\s', x) and ' -f ' in x]
    return not running or any(name in x.split() for x in running)


def prepare_browsers(wanted):
    """
    clients where only browsers are decrypted, for tls_browsers.py: a file with addresses, filled once a minute
    :return: does Squid have to be started again?
    """
    _write_changed(os.path.join(STATE_DIR, 'tls_browsers.txt'), ''.join('%s\n' % x for x in wanted))
    fill_browsers(wanted)
    return bool(wanted) and not squid_runs_with(os.path.join(SQUID_DIR, 'bergfried-squid.conf'))


def _write_changed(filename, content):
    if _read(filename) != content:
        _write_atomic(filename, content)


def fill_browsers(wanted, lookup=None):
    addresses, names = [], [x for x in wanted if x.startswith(('user:', 'group:', 'device:'))]
    for value in wanted:
        if value not in names:
            try:
                addresses.append(str(ipaddress.ip_network(value, strict=False)))
            except ValueError:
                continue
    if names:
        if lookup is None:
            from lib.compiler import make_lookup
            lookup = make_lookup(STATE_DIR)
        addresses += lookup(names)[0]
    # an empty file means everything is decrypted, as without this setting
    filename, content = os.path.join(SQUID_DIR, 'bergfried_browsers.acl'), ''.join('%s\n' % x for x in sorted(set(addresses)))
    if _read(filename) != content:
        _write_atomic(filename, content, 0o644)


def seen_browsers():
    """ :return: [{'label', 'browser', 'other'}] since yesterday, by tls_browsers.py """
    try:
        days = json.loads(_read(BROWSERS_SEEN) or '{}')
        rows, known = {}, people()
        for day, clients in days.items():
            if int(day) < time.time() // 86400 - 1:
                continue
            for client, (browser, other) in clients.items():
                item = rows.setdefault(person(client, *known)['label'], [0, 0])
                item[0] += int(browser)
                item[1] += int(other)
    except (ValueError, TypeError, AttributeError):
        return []
    return [{'label': k, 'browser': v[0], 'other': v[1]} for k, v in sorted(rows.items(), key=lambda x: -sum(x[1]))[:20]]


def current_status():
    try:
        status = json.loads(_read(os.path.join(STATE_DIR, 'tls_status.json')) or '{}')
    except ValueError:
        return {}
    if status.get('active') and (_read(os.path.join(STATE_DIR, 'tls_browsers.txt')) or '').strip():
        status['browsers'] = seen_browsers()
        for item in status['browsers']:
            if item['other'] >= 300 and not item['browser']:
                status['notes'].append('only browsers: none was recognised for %s, nothing of it is decrypted (another browser, or a new version?)' % item['label'])
    return status


def collect_refused(now=None, new=None):
    """
    Android and many programs with an own list of authorities break the connection off when they see the certificate of the
    firewall. Squid writes a line for each (squid.conf), here they are added up for each server and removed from the log.
    """
    now = now or time.time()
    filename = os.path.join(STATE_DIR, 'tls_refused.json')
    try:
        data = json.loads(_read(filename) or '{}')
    except ValueError:
        data = {}
    hosts = {x['host']: x for x in data.get('hosts') or [] if now - x['last'] < REFUSED_DAYS * 86400}
    recent = []
    try:
        with open(REFUSED_LOG, 'r+b') as handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - (1 << 20)))
            # Squid may go on writing at its old place, then there are zeros in front
            text = handle.read().replace(b'\0', b'').decode(errors='replace')
            handle.truncate(0)
    except OSError:
        text = ''
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 6 or not parts[0].isdigit() or parts[4] != 'ERR_SECURE_ACCEPT_FAIL':
            continue
        host = (parts[2] if parts[2] != '-' else parts[3]).lower().strip('[]').rstrip('.')
        if not re.fullmatch(r'[a-z0-9:._-]{1,253}', host):
            continue
        recent.append((parts[1], host, parts[3]))
        item = hosts.setdefault(host, {'host': host, 'count': 0, 'clients': [], 'last': 0, 'sure': False})
        item['count'] += 1
        item['last'] = max(item['last'], min(int(parts[0]), int(now)))
        # alerts of TLS: bad or unknown certificate, unknown authority. Without one the program only hung up
        item['sure'] = item['sure'] or bool(re.search(r'TLS_LIB_ERR=A00041[2-8]', parts[5]))
        if parts[1] not in item['clients']:
            item['clients'] = (item['clients'] + [parts[1]])[-20:]
    result = sorted(hosts.values(), key=lambda x: -x['last'])[:500]
    if result != data.get('hosts'):
        _write_atomic(filename, json.dumps({'hosts': result}))
    if new is not None:
        new.extend(recent)
    return result


def exceptions(seconds=50, pause=5):
    """ servers that are not decrypted for single users and devices, once a minute until the next run """
    from lib.compiler import make_lookup
    from lib.learn import dump_cache
    settings = load_settings()
    if not settings['enabled'] or not (settings['exceptions'] or settings['browsers_only']):
        return 0
    end, resolved = time.time() + seconds, resolve(sorted({y for x in settings['exceptions'].values() for y in x})[:200])
    while True:
        refused_now = []
        collect_refused(new=refused_now)
        # the lookup keeps what it has read, who is logged on may change
        if settings['browsers_only']:
            fill_browsers(settings['browsers_only'], make_lookup(STATE_DIR))
            squid_permissions()
        Exceptions(settings['exceptions'], STATE_DIR, make_lookup(STATE_DIR)).update(dump_cache(), refused_now, resolved)
        if time.time() + pause > end:
            return len(settings['exceptions'])
        time.sleep(pause)


def refused():
    """ without the servers that are no longer decrypted """
    exempt = {x.strip().lstrip('.') for x in (_read(ACL_FILE) or '').splitlines() if x.startswith('.')}
    rows, known = [], people()
    for item in collect_refused():
        parts = item['host'].split('.')
        if not any('.'.join(parts[i:]) in exempt for i in range(len(parts))):
            rows.append(dict(item, who=[person(x, *known) for x in item['clients']]))
    return rows


def people():
    """ :return: ({address: session}, {address: device}) """
    try:
        with open(os.path.join(STATE_DIR, 'identity', 'sessions.json')) as handle:
            sessions = json.load(handle)
    except (OSError, ValueError):
        sessions = {}
    from lib.devices import by_address
    return sessions, by_address(STATE_DIR)


def person(address, sessions, devices):
    """ the best name for an exception: an address may belong to somebody else tomorrow """
    user = (sessions.get(address) or {}).get('user')
    if user and re.fullmatch(r'[^,=\r\n]{1,115}', user):
        return {'value': 'user:' + user, 'label': user}
    device = devices.get(address)
    if device:
        return {'value': 'device:' + device['mac'], 'label': device.get('name') or address}
    return {'value': address, 'label': address}


def main(argv):
    command = argv[1] if len(argv) > 1 else 'status'
    if command in ('apply', 'update'):
        status = apply(load_settings(), update=(command == 'update'))
        collect_refused()
        print('OK %s, %d sources, %d sites not decrypted%s%s%s' % (
            'active' if status['active'] else 'inactive', status['sources'], status['bypass'],
            ', acl changed' if status['acl_changed'] else '', ', rules changed' if status['rules_changed'] else '', ', restart needed' if status['restart'] else ''))
        for line in status['problems'] + status['notes']:
            print('NOTE %s' % line)
        return 0
    if command == 'exceptions':
        print('OK %d' % exceptions())
        return 0
    if command == 'permissions':
        print('OK %d corrected' % squid_permissions())
        return 0
    if command == 'refused':
        print(json.dumps({'hosts': refused()}))
        return 0
    if command == 'status':
        print(json.dumps(current_status()))
        return 0
    print('ERROR unknown command %s' % command)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
