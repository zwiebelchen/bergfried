"""
The MISP connection against a real MISP server (the containers of the MISP project), workflow misp.yml:
test-misp.py <address> <API key>
"""
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'security')
STATE = '/tmp/misp-test'
os.environ['BERGFRIED_CLAMAV_DIR'] = STATE + '/clamav'
os.makedirs(STATE + '/clamav', exist_ok=True)
sys.path.insert(0, os.path.join(SRC, 'bergfried/src/opnsense/scripts/bergfried'))
sys.path.append(os.path.join(SRC, 'bergfried-misp/src/opnsense/scripts/bergfried'))
import lib.providers  # noqa: E402
lib.providers.__path__.append(os.path.join(SRC, 'bergfried-misp/src/opnsense/scripts/bergfried/lib/providers'))
from lib.events import EventStore  # noqa: E402
from lib.providers import misp  # noqa: E402
import misp_sightings  # noqa: E402

failed = []
FILE = b'harmless test file, declared malware by the test'


def result(name, good, detail=''):
    line = '%s  %s%s' % ('ok    ' if good else 'FAILED', name, ': ' + str(detail)[:500] if detail or not good else '')
    print(line, flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as handle:
            handle.write('* %s\n' % line.replace('  ', ' '))
    if not good:
        failed.append(name)


def main(url, key):
    def provider(**more):
        return misp.Provider({'enabled': True, 'extensions': {'BergfriedMisp': dict({'enabled': '1', 'url': url, 'api_key': key, 'verify': '0', 'days': '30', 'sightings': '1'}, **more)}}, STATE)
    settings = provider().settings

    def ask(path, body):
        return misp.call(settings, path, body)

    def event(info, attributes, publish=True, tag=None):
        body = {'info': info, 'distribution': '0', 'threat_level_id': '1', 'analysis': '2', 'Attribute': [
            {'type': kind, 'category': 'Payload delivery' if 'sha' in kind or 'md5' in kind else 'Network activity', 'value': value, 'to_ids': to_ids} for kind, value, to_ids in attributes]}
        if tag:
            body['Tag'] = [{'name': tag}]
        number = ask('/events/add', body)['Event']['id']
        if publish:
            print('published: %s' % json.dumps(ask('/events/publish/%s' % number, {}))[:200], flush=True)
        return number
    digest = hashlib.sha256(FILE).hexdigest()
    first = event('Bergfried test', [
        ('ip-dst', '45.9.148.7', True), ('ip-dst|port', '45.9.148.8|443', True), ('ip-src', '45.9.149.0/24', True), ('domain', 'evil-test.net', True), ('hostname', 'c2.shared-test.net', True),
        ('domain|ip', 'both-test.net|45.9.148.9', True), ('filename|sha256', 'a.exe|' + digest, True), ('md5', hashlib.md5(FILE).hexdigest(), True), ('ip-dst', '45.9.148.99', False)])
    event('Draft', [('ip-dst', '45.9.150.1', True)], publish=False)
    event('Tagged', [('domain', 'tagged-test.net', True)], tag='bergfried:wanted')

    def read(kind, item):
        try:
            with open(item.path(kind)) as handle:
                return set(handle.read().split())
        except OSError:
            return set()
    item, networks, names = provider(), set(), set()
    for _ in range(30):
        # MISP publishes in the background
        item.refresh(force=True)
        networks, names = read('ip', item), read('domain', item)
        if '45.9.148.7/32' in networks and '*.tagged-test.net' in names:
            break
        time.sleep(5)
    result('addresses', networks == {'45.9.148.7/32', '45.9.148.8/32', '45.9.149.0/24', '45.9.148.9/32'}, (sorted(networks), item.meta()))
    result('without what is not meant for detection, and without drafts', not {'45.9.148.99/32', '45.9.150.1/32'} & networks)
    result('names', names == {'*.evil-test.net', 'c2.shared-test.net', '*.both-test.net', '*.tagged-test.net'}, sorted(names))
    signatures = ''.join(open(STATE + '/clamav/bergfried-misp.%s' % x).read() for x in ('hdb', 'hsb'))
    result('checksums for ClamAV with the number of the event', 'MISP.Event-%s.%s' % (first, digest[:16]) in signatures and signatures.count('\n') == 2, signatures)
    with open(STATE + '/file', 'wb') as handle:
        handle.write(FILE)
    done = subprocess.run(['clamscan', '--no-summary', '-d', STATE + '/clamav', STATE + '/file'], capture_output=True, text=True)
    result('ClamAV finds the file', 'MISP.Event-%s' % first in done.stdout, done.stdout + done.stderr)

    tagged = provider(tags='bergfried:wanted')
    tagged.refresh(force=True)
    result('only with a tag', read('domain', tagged) == {'*.tagged-test.net'} and not read('ip', tagged), sorted(read('domain', tagged)))
    without = provider(tags='!bergfried:wanted')
    without.refresh(force=True)
    result('without a tag', '*.tagged-test.net' not in read('domain', without) and '*.evil-test.net' in read('domain', without), sorted(read('domain', without)))

    # large public name servers are on a warning list of MISP
    print('warning lists: %s' % json.dumps(ask('/warninglists/toggleEnable', {'name': '%public DNS resolvers%', 'enabled': True}))[:300], flush=True)
    event('A mistake', [('ip-dst', '8.8.8.8', True), ('ip-dst', '45.9.148.20', True)])
    for _ in range(30):
        item.refresh(force=True)
        networks = read('ip', item)
        if '45.9.148.20/32' in networks:
            break
        time.sleep(5)
    result('a public name server is left out (warning list)', '45.9.148.20/32' in networks and '8.8.8.8/32' not in networks, sorted(networks))

    now = time.time()
    misp_sightings.report(item, STATE, now)
    store = EventStore(STATE + '/events.db')
    misp_sightings.report(item, STATE, now)
    store.add([{'time': now, 'layer': 'pf', 'action': 'block', 'src': '192.168.1.5', 'dst': '45.9.148.7', 'detail': None, 'user': 'jdoe'},
               {'time': now, 'layer': 'dns', 'action': 'block', 'src': '192.168.1.5', 'dst': 'www.evil-test.net', 'detail': None, 'user': 'jdoe'}])
    store.close()
    sent = misp_sightings.report(item, STATE, now + 1)
    result('hits are reported back', sent == 2, sent)
    known = json.dumps(ask('/sightings/restSearch/event', {'id': first, 'returnFormat': 'json'}))
    result('and MISP knows them, without client and user', known.count('"date_sighting"') == 2 and 'Bergfried' in known and '192.168' not in known and 'jdoe' not in known, known)

    wrong = misp.Provider({'enabled': True, 'extensions': {'BergfriedMisp': {'enabled': '1', 'url': url, 'api_key': 'x' * 40, 'verify': '0'}}}, STATE)
    before = read('ip', wrong)
    wrong.refresh(force=True)
    result('a wrong key: a clear message, the last data stay', 'API key' in str(wrong.meta().get('error')) and read('ip', wrong) == before, wrong.meta())
    return bool(failed)


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:3]))
