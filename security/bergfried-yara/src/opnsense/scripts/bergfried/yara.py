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

    YARA rules for ClamAV (os-bergfried-yara).

        yara.py apply    build and install the rules
        yara.py update   the same, looks for a new collection (cron, daily)
        yara.py status   state for the settings page

    ClamAV reads *.yar files in its database directory, but only a part of
    the language: no modules (pe, hash ...), every rule needs strings. It
    skips what it does not understand, and a broken rule can silently disable
    the one after it. So each rule is loaded with clamscan first, in halves
    until the bad ones are found, and only clean ones are installed.
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import syslog
import tempfile
import time
import urllib.request
import zipfile

SETTINGS = os.environ.get('BERGFRIED_YARA_SETTINGS', '/usr/local/etc/bergfried/yara.json')
STATE_DIR = os.environ.get('BERGFRIED_YARA_STATE', '/var/db/bergfried/yara')
CLAMAV_DIR = os.environ.get('BERGFRIED_CLAMAV_DIR', '/var/db/clamav')
CLAMSCAN = os.environ.get('BERGFRIED_CLAMSCAN', '/usr/local/bin/clamscan')
CLAMDSCAN = '/usr/local/bin/clamdscan'
# programs known to be harmless, a rule that matches them is not good enough
GOODWARE = os.environ.get('BERGFRIED_GOODWARE', '/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin').split(':')
URL = 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip'
USER_AGENT = 'OPNsense-bergfried-yara/0.1'
MIN_INTERVAL = 24 * 3600
RETRY_AFTER_FAILURE = 3600
MAX_SIZE = 100 * 1024 * 1024
LICENSES = (
    ('Detection Rule License', 'DRL 1.1'), ('Apache License', 'Apache-2.0'), ('BSD', 'BSD'), ('MIT License', 'MIT'),
    ('GNU General Public License', 'GPL'), ('GNU GENERAL PUBLIC LICENSE', 'GPL'),
    ('Redistribution and use in source and binary forms', 'BSD'),
)
MODULES = re.compile(r'\b(?:pe|elf|dotnet|hash|math|cuckoo|magic|time|console|string|lnk|macho|dex|vt)\.[a-z_]')
RULE = re.compile(r'(?m)^[ \t]*((?:(?:private|global)\s+)*)rule\s+([A-Za-z_][A-Za-z0-9_]*)')


def _read_json(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_changed(filename, content):
    try:
        with open(filename) as handle:
            if handle.read() == content:
                return False
    except (OSError, ValueError):
        pass
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, filename)
    return True


def load_settings(filename=None):
    raw = _read_json(filename or SETTINGS).get('yara') or {}
    return {
        'enabled': raw.get('enabled') == '1',
        'public': raw.get('public', '1') == '1',
        'off': [x.strip() for x in (raw.get('off') or '').split(',') if x.strip()],
        'rules': raw.get('rules') or '',
        'clamav': (raw.get('clamav') if 'clamav' in raw else _read_json(filename or SETTINGS).get('clamav')) == '1',
    }


# ---------------------------------------------------------------- language

def strip_literals(text):
    """ text of the same length, comments, strings and regular expressions blanked out """
    result = []
    i, end = 0, len(text)
    while i < end:
        char = text[i]
        if text.startswith('//', i):
            stop = text.find('\n', i)
            stop = end if stop < 0 else stop
        elif text.startswith('/*', i):
            stop = text.find('*/', i + 2)
            stop = end if stop < 0 else stop + 2
        elif char == '"' or (char == '/' and re.search(r'(?:=|\bmatches|\()\s*$', text[max(0, i - 40):i])):
            stop = i + 1
            while stop < end and text[stop] != char and text[stop] != '\n':
                stop += 2 if text[stop] == '\\' else 1
            stop = min(stop + 1, end)
        else:
            result.append(char)
            i += 1
            continue
        result.append(re.sub(r'[^\n]', ' ', text[i:stop]))
        i = stop
    return ''.join(result)


def split_rules(text):
    """ :return: [(name, text of the rule, code without literals, private or global?)] """
    code = strip_literals(text)
    result = []
    for match in RULE.finditer(code):
        start = code.find('{', match.end())
        depth, pos = 0, start
        while 0 <= pos < len(code):
            depth += {'{': 1, '}': -1}.get(code[pos], 0)
            pos += 1
            if depth == 0:
                result.append((match.group(2), text[match.start():pos].strip(), code[match.start():pos],
                               bool(match.group(1).strip())))
                break
    return result


def license_of(header):
    for needle, name in LICENSES:
        if needle in header:
            return name
    return None


def open_sources(text):
    """
    Parts of a YARA Forge file with an open license.
    :return: [(repository, license, rules)], number of rules without a license
    """
    result, dropped = [], 0
    for part in re.split(r'(?m)^/\*\n \* YARA Rule Set\n', text)[1:]:
        header, _, body = part.partition('*/')
        name = re.search(r'Repository Name:\s*(.*)', header)
        rules = split_rules(body)
        license_name = license_of(header.partition('LICENSE')[2])
        if license_name is None:
            dropped += len(rules)
        else:
            result.append((name.group(1).strip() if name else '?', license_name, rules))
    return result, dropped


def supported(rules, off=()):
    """ rules without modules, references to other rules and duplicates """
    result, seen = [], set()
    names = set(x[0] for x in rules)
    for name, text, code, special in rules:
        condition = code[code.rfind('condition'):]
        if name in seen or name in off or special or MODULES.search(condition) or 'strings' not in code:
            continue
        if any(x in names for x in re.findall(r'(?<![$#@!A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*', condition)):
            continue
        seen.add(name)
        result.append((name, text))
    return result


# ------------------------------------------------------------------ ClamAV

def complaint(rules, run=subprocess.run):
    """ first message of ClamAV about these rules, '' when it takes all of them """
    with tempfile.TemporaryDirectory(prefix='bergfried-yara-') as folder:
        database = os.path.join(folder, 'try.yar')
        with open(database, 'w') as handle:
            handle.write('\n'.join(x[1] for x in rules) + '\n')
        empty = os.path.join(folder, 'empty')
        open(empty, 'w').close()
        result = run([CLAMSCAN, '--no-summary', '-d', database, empty], capture_output=True, text=True, errors='replace')
    for line in (result.stderr + result.stdout).splitlines():
        if line.startswith('LibClamAV Error') or line.startswith('LibClamAV Warning') or line.startswith('ERROR'):
            return re.sub(r'^LibClamAV \w+: |try\.yar ', '', line).strip()
    return '' if result.returncode in (0, 1) else 'clamscan failed (%d)' % result.returncode


def accepted(rules):
    """ :return: ([rules ClamAV loads without a word], {name: message}) """
    if not rules:
        return [], {}
    message = complaint(rules)
    if not message:
        return list(rules), {}
    if len(rules) == 1:
        return [], {rules[0][0]: message}
    middle = len(rules) // 2
    good, bad = accepted(rules[:middle])
    more, worse = accepted(rules[middle:])
    return good + more, dict(bad, **worse)


def false_positives(rules):
    """ names of rules that match programs of this system """
    folders = sorted(set(os.path.realpath(x) for x in GOODWARE if os.path.isdir(x)))
    if not rules or not folders:
        return set()
    with tempfile.NamedTemporaryFile('w', suffix='.yar', prefix='bergfried-yara-') as handle:
        handle.write('\n'.join(x[1] for x in rules) + '\n')
        handle.flush()
        result = subprocess.run([CLAMSCAN, '--no-summary', '-i', '-z', '-r', '-d', handle.name] + folders,
                                capture_output=True, text=True, errors='replace')
    return set(re.findall(r'YARA\.([A-Za-z0-9_]+)\.UNOFFICIAL FOUND', result.stdout))


# ------------------------------------------------------------------- build

def fetch():
    request = urllib.request.Request(URL, headers={'User-Agent': USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        payload = response.read(MAX_SIZE + 1)
    if len(payload) > MAX_SIZE:
        raise ValueError('collection too large')
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        names = [x for x in archive.namelist() if x.endswith('.yar')]
        if len(names) != 1 or archive.getinfo(names[0]).file_size > MAX_SIZE:
            raise ValueError('unexpected content of the collection')
        return archive.read(names[0]).decode('utf-8', 'replace')


def refresh(meta, now=None):
    """ download the collection, at most once a day """
    now = now or time.time()
    path = os.path.join(STATE_DIR, 'forge.yar')
    if meta.get('error') and now - meta.get('last_attempt', 0) < RETRY_AFTER_FAILURE:
        return path
    if os.path.isfile(path) and now - meta.get('last_success', 0) < MIN_INTERVAL:
        return path
    meta['last_attempt'] = now
    try:
        text = fetch()
        if not open_sources(text)[0]:
            raise ValueError('no rules in the collection')
        _write_changed(path, text)
        meta.update(last_success=now, error=None)
    except Exception as exc:
        meta['error'] = str(exc)
        syslog.syslog(syslog.LOG_ERR, 'bergfried: YARA rules download failed (%s)' % exc)
    return path


def install(name, rules, header):
    filename = os.path.join(CLAMAV_DIR, name)
    if rules:
        return _write_changed(filename, '// %s\n%s\n' % (header, '\n\n'.join(x[1] for x in rules)))
    if os.path.isfile(filename):
        os.unlink(filename)
        return True
    return False


def apply(settings):
    os.makedirs(STATE_DIR, exist_ok=True)
    meta_file = os.path.join(STATE_DIR, 'state.json')
    meta = _read_json(meta_file)
    changed = False
    if not os.path.isdir(CLAMAV_DIR) or not os.path.exists(CLAMSCAN):
        meta['problem'] = 'ClamAV is not installed (os-clamav)'
        _write_changed(meta_file, json.dumps(meta))
        return False
    meta['problem'] = ''
    if not settings['enabled']:
        changed = install('bergfried-yara.yar', [], '')
        changed = install('bergfried-yara-own.yar', [], '') or changed
        meta.pop('key', None)
    else:
        own = split_rules(settings['rules'])
        # own rules: say what is wrong instead of leaving them out silently
        candidates = supported(own, settings['off'])
        good, bad = accepted(candidates)
        known = set(x[0] for x in candidates)
        for name, _, code, special in own:
            if name not in known and name not in settings['off']:
                bad[name] = 'ClamAV supports no private or global rules' if special else \
                    'modules (pe, hash ...), references to other rules, duplicate names and rules without strings ' \
                    'are not supported by ClamAV'
        if settings['rules'].strip() and not own:
            bad['-'] = 'no complete rule found, check the braces'
        changed = install('bergfried-yara-own.yar', good, 'own rules, managed by Bergfried')
        meta['own'] = {'rules': len(good), 'errors': bad}
        if settings['public']:
            path = refresh(meta)
            if os.path.isfile(path):
                with open(path) as handle:
                    text = handle.read()
                version = subprocess.run([CLAMSCAN, '--version'], capture_output=True, text=True).stdout.split('/')[0]
                key = hashlib.sha256(json.dumps([text, settings['off'], version, 1]).encode()).hexdigest()
                target = os.path.join(CLAMAV_DIR, 'bergfried-yara.yar')
                if meta.get('key') != key or not os.path.isfile(target):
                    sources, unlicensed = open_sources(text)
                    everything = [rule for source in sources for rule in source[2]]
                    usable = supported(everything, settings['off'])
                    rules, bad = accepted(usable)
                    alarms = false_positives(rules)
                    rules = [x for x in rules if x[0] not in alarms]
                    changed = install('bergfried-yara.yar', rules, 'YARA Forge (https://github.com/YARAHQ/yara-forge), '
                                      'licenses per source: ' + ', '.join('%s %s' % x[:2] for x in sources)) or changed
                    meta.update(key=key, public={
                        'rules': len(rules), 'unsupported': len(everything) - len(usable) + len(bad),
                        'unlicensed': unlicensed, 'false_positives': sorted(alarms),
                        'sources': [{'name': x[0], 'license': x[1], 'rules': len(x[2])} for x in sources]})
                    syslog.syslog(syslog.LOG_NOTICE, 'bergfried: %d YARA rules installed for ClamAV' % len(rules))
        else:
            changed = install('bergfried-yara.yar', [], '') or changed
            meta.pop('key', None)
            meta.pop('public', None)
    _write_changed(meta_file, json.dumps(meta))
    if changed and os.path.exists(CLAMDSCAN):
        from lib import clamav
        clamav.reload()
    return changed


def status(settings):
    meta = _read_json(os.path.join(STATE_DIR, 'state.json'))
    problems, notes = [], []
    if settings['enabled']:
        if meta.get('problem'):
            problems.append(meta['problem'])
        elif not settings['clamav']:
            problems.append('ClamAV is disabled (Services: ClamAV)')
        if settings['public'] and meta.get('error'):
            notes.append('download of the collection failed: %s' % meta['error'])
        for name, message in sorted((meta.get('own') or {}).get('errors', {}).items()):
            notes.append('own rule %s: %s' % (name, message))
    return {'enabled': settings['enabled'], 'active': settings['enabled'] and not problems, 'problems': problems,
            'notes': notes, 'own': (meta.get('own') or {}).get('rules', 0) if settings['enabled'] else 0,
            'public': (meta.get('public') or {}) if settings['enabled'] else {}, 'updated': meta.get('last_success') or 0}


def main(argv):
    command = argv[1] if len(argv) > 1 else 'status'
    settings = load_settings()
    if command in ('apply', 'update'):
        if command == 'update' and not settings['enabled']:
            return 0
        print('OK%s' % (' changed' if apply(settings) else ''))
        return 0
    if command == 'status':
        import hashes
        print(json.dumps(dict(status(settings), hashes=hashes.status(hashes.load_settings()))))
        return 0
    print('ERROR unknown command %s' % command)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
