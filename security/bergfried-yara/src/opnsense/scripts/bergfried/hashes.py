#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Known files (os-bergfried-yara): checksums of malware from open sources and
    own lists become signatures of ClamAV, own exceptions its list of good files.

        hashes.py apply     install, download what is missing
        hashes.py update    the same, called every hour (cron)

    Only checksums that are downloaded are compared: nothing about the files of
    this network goes to anybody.
"""
import csv
import io
import json
import os
import re
import subprocess
import sys
import syslog
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from yara import CLAMAV_DIR, CLAMDSCAN, MAX_SIZE, RETRY_AFTER_FAILURE, STATE_DIR, USER_AGENT, _read_json, _write_changed

CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
DAY = 86400
# of the last days only, the list itself holds the last 48 hours
BAZAAR_DAYS = 90
HASH = re.compile(r'\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b')
# empty files are in many lists by mistake
EMPTY = {'d41d8cd98f00b204e9800998ecf8427e', 'da39a3ee5e6b4b0d3255bfef95601890afd80709',
         'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
SOURCES = {
    'eset': {'name': 'ESET malware-ioc', 'license': 'BSD-2-Clause', 'home': 'https://github.com/eset/malware-ioc', 'interval': DAY,
             'url': 'https://codeload.github.com/eset/malware-ioc/zip/refs/heads/master'},
    'sigbase': {'name': 'signature-base (Florian Roth)', 'license': 'DRL 1.1', 'home': 'https://github.com/Neo23x0/signature-base', 'interval': DAY,
                'url': 'https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt'},
    'bazaar': {'name': 'MalwareBazaar (abuse.ch)', 'license': 'terms of abuse.ch', 'home': 'https://bazaar.abuse.ch', 'interval': 3600,
               'url': 'https://mb-api.abuse.ch/v2/files/exports/%s/recent.csv'},
}


def load_settings(filename=None):
    """ read here and not by a template: the key of abuse.ch must not be in a file that others can read """
    try:
        node = ET.parse(filename or CONFIG).getroot().find('./OPNsense/BergfriedYara')
    except (OSError, ET.ParseError):
        node = None

    def text(name):
        return (node.findtext(name) or '').strip() if node is not None else ''
    return {'enabled': text('hashes') == '1', 'sources': [x for x in text('hash_sources').split(',') if x in SOURCES], 'key': text('bazaar_secret'),
            'block': text('hash_block'), 'allow': text('hash_allow')}


def label(text):
    """ name of a signature: ClamAV takes no spaces and colons there """
    return re.sub(r'[^A-Za-z0-9]+', '_', text).strip('_')[:60] or 'Malware'


def own(text):
    """ :return: ({hash: remark}, [lines without a hash]) """
    found, bad = {}, []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = HASH.search(line.lower())
        if match is None:
            bad.append(line[:60])
        else:
            found[match.group(0)] = (line[:match.start()] + line[match.end():]).strip(' ;,#\t')
    return found, bad


def fetch(url):
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        payload = response.read(MAX_SIZE + 1)
    if len(payload) > MAX_SIZE:
        raise ValueError('list too large')
    return payload


def parse(source, payload):
    """ :return: {hash: label} """
    result = {}
    if source == 'eset':
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            # the same samples in three notations, one is enough
            for item in archive.infolist():
                parts = item.filename.split('/')
                if parts[-1] == 'samples.sha256' and item.file_size < MAX_SIZE:
                    for x in HASH.findall(archive.read(item).decode('utf-8', 'replace').lower()):
                        result[x] = label(parts[-2])
    elif source == 'sigbase':
        for line in payload.decode('utf-8', 'replace').splitlines():
            value, _, text = line.partition(';')
            if HASH.fullmatch(value.strip().lower()):
                # the addresses of reports are long and say little
                result[value.strip().lower()] = label(re.sub(r'https?://\S+', '', text))
    else:
        for row in csv.reader(io.StringIO(payload.decode('utf-8', 'replace')), skipinitialspace=True):
            if len(row) > 8 and HASH.fullmatch(row[1].lower()):
                result[row[1].lower()] = label(row[8] if row[8] not in ('', 'n/a') else 'Malware')
    return {k: v for k, v in result.items() if k not in EMPTY}


def refresh(source, settings, meta, now):
    """ :return: {hash: label}, from the last download when there is nothing new """
    filename = os.path.join(STATE_DIR, 'hashes-%s.json' % source)
    known = _read_json(filename)
    if source == 'bazaar' and not settings['key']:
        meta['error'] = 'needs the Auth-Key of abuse.ch'
        return known
    wait = RETRY_AFTER_FAILURE if meta.get('error') else SOURCES[source]['interval'] - 600
    if now - meta.get('last_attempt', 0) < wait and (known or meta.get('error')) and meta.get('key') == bool(settings['key']):
        return known
    meta.update(last_attempt=now, key=bool(settings['key']))
    try:
        url = SOURCES[source]['url']
        found = parse(source, fetch(url % settings['key'] if source == 'bazaar' else url))
        if not found:
            raise ValueError('no checksums in the list')
        # [label, day]: this one only holds the last two days, so the older ones are kept
        old = {k: v for k, v in known.items() if v[1] > now / DAY - BAZAAR_DAYS} if source == 'bazaar' else {}
        known = dict(old, **{k: [v, int(now / DAY)] for k, v in found.items()})
        _write_changed(filename, json.dumps(known))
        meta.update(last_success=now, error=None)
    except Exception as exc:
        # the address contains the key
        message = str(exc).replace(settings['key'], '***') if settings['key'] else str(exc)
        meta['error'] = message
        syslog.syslog(syslog.LOG_ERR, 'bergfried: checksums of %s not downloaded (%s)' % (SOURCES[source]['name'], message))
    return known


def signatures(found):
    """ {extension: content}, the size of the files is not known: needs functionality level 73 """
    lines = {'hdb': [], 'hsb': []}
    for value, name in sorted(found.items()):
        lines['hdb' if len(value) == 32 else 'hsb'].append('%s:*:Known.%s:73\n' % (value, name))
    return {k: ''.join(v) for k, v in lines.items()}


def apply(settings, now=None, run=subprocess.run):
    now = now or time.time()
    if not os.path.isdir(CLAMAV_DIR):
        return False
    os.makedirs(STATE_DIR, exist_ok=True)
    state_file = os.path.join(STATE_DIR, 'hashes.json')
    state = _read_json(state_file)
    found, good, notes = {}, {}, []
    sources = {}
    if settings['enabled']:
        for source in SOURCES:
            if source in settings['sources']:
                meta = (state.get('sources') or {}).get(source) or {}
                known = refresh(source, settings, meta, now)
                sources[source] = dict(meta, count=len(known))
                found.update({k: '%s.%s' % (label(source).capitalize(), v[0]) for k, v in known.items()})
        block, bad = own(settings['block'])
        good, more = own(settings['allow'])
        found.update({k: 'Own.%s' % label(v) for k, v in block.items()})
        notes = ['no checksum in this line: %s' % x for x in bad + more]
        found = {k: v for k, v in found.items() if k not in good}
    contents = signatures(found)
    # a good file is good for all signatures of ClamAV, not only for these
    contents.update({'fp': ''.join('%s:*:Own.Good:73\n' % x for x in sorted(good) if len(x) == 32), 'sfp': ''.join('%s:*:Own.Good:73\n' % x for x in sorted(good) if len(x) > 32)})
    changed = False
    for extension, content in contents.items():
        filename = os.path.join(CLAMAV_DIR, 'bergfried-known.%s' % extension)
        if content:
            changed = _write_changed(filename, content) or changed
        elif os.path.isfile(filename):
            os.unlink(filename)
            changed = True
    _write_changed(state_file, json.dumps({'sources': sources, 'notes': notes, 'count': len(found), 'good': len(good)}))
    if changed and os.path.exists(CLAMDSCAN):
        run([CLAMDSCAN, '--reload'], capture_output=True)
    return changed


def status(settings):
    state = _read_json(os.path.join(STATE_DIR, 'hashes.json'))
    if not settings['enabled']:
        return {'enabled': False, 'count': 0, 'good': 0, 'sources': [], 'notes': []}
    sources = state.get('sources') or {}
    return {'enabled': True, 'count': state.get('count', 0), 'good': state.get('good', 0), 'notes': state.get('notes') or [], 'sources': [
        dict({x: SOURCES[k][x] for x in ('name', 'license', 'home')}, count=sources[k].get('count', 0), updated=sources[k].get('last_success') or 0, error=sources[k].get('error') or '')
        for k in SOURCES if k in sources]}


def main(argv):
    settings = load_settings()
    if len(argv) > 1 and argv[1] in ('apply', 'update'):
        if argv[1] == 'update' and not settings['enabled']:
            return 0
        print('OK%s' % (' changed' if apply(settings) else ''))
        return 0
    print('ERROR usage: hashes.py apply|update')
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
