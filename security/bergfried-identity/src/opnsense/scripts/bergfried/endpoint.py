#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    State of the computers from Wazuh (lib/wazuh.py) for policies: device:*healthy,
    device:*compromised ..., called by configd:

      run        every five minutes
      status     JSON for the page
      test       does the server answer?
"""
import fcntl
import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import POLICY_FILE, STATE_DIR, wazuh  # noqa: E402

CONFIG = os.environ.get('BERGFRIED_CONFIG_XML', '/conf/config.xml')
CONFIGCTL = '/usr/local/sbin/configctl'
# Wazuh does not answer: so long the last known state counts
KEEP = 86400


def path(name):
    return os.path.join(STATE_DIR, name)


def settings(config=None):
    """ the passwords stay in config.xml """
    try:
        node = ET.parse(config or CONFIG).getroot().find('./OPNsense/BergfriedIdentity')
    except (OSError, ET.ParseError):
        node = None

    def get(name, default=''):
        value = node.findtext('wazuh_' + name) if node is not None else None
        return (default if value is None else value).strip()

    def number(name, default):
        try:
            return int(get(name, str(default)))
        except ValueError:
            return default
    return {'enabled': get('enabled') == '1', 'url': get('url'), 'user': get('user'), 'password': get('secret'), 'verify': get('verify', '1') == '1',
            'indexer': get('indexer_url'), 'indexer_user': get('indexer_user'), 'indexer_password': get('indexer_secret'),
            'level': number('level', 12), 'hours': number('hours', 24), 'holes': number('holes', 0), 'score': number('score', 0), 'silent': number('silent', 60)}


def read():
    try:
        with open(path('endpoint.json')) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(data):
    with os.fdopen(os.open(path('endpoint.json.tmp'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640), 'w') as handle:
        json.dump(data, handle)
    os.replace(path('endpoint.json.tmp'), path('endpoint.json'))


def followed():
    """ does a policy ask for the state? """
    try:
        with open(POLICY_FILE) as handle:
            text = handle.read()
    except (OSError, ValueError):
        return False
    return any('device:*' + x in text for x in list(wazuh.STATES) + ['unmanaged'])


def apply_policies():
    if os.path.exists(CONFIGCTL):
        subprocess.run([CONFIGCTL, 'bergfried', 'identity'], capture_output=True)


def run(config, server=None, indexer=None, now=None, apply=apply_policies, follow=followed):
    now, before = now or time.time(), read()
    if not config['enabled']:
        if before:
            os.unlink(path('endpoint.json'))
            if follow():
                apply()
        return {}
    data = dict(before, asked=now, error='')
    try:
        problem = wazuh.problem(config['url']) or (wazuh.problem(config['indexer']) if config['indexer'] else '') if server is None else ''
        if problem:
            raise wazuh.WazuhError(problem)
        server = server or wazuh.Server(config['url'], config['user'], config['password'], config['verify'])
        if indexer is None and config['indexer']:
            indexer = wazuh.Indexer(config['indexer'], config['indexer_user'], config['indexer_password'], config['verify'])
        computers, notes = wazuh.collect(config, server, indexer, now)
        for computer in computers.values():
            computer['state'], computer['reasons'] = wazuh.judge(computer, config, now)
        data.update(computers=computers, notes=notes, updated=now)
    except wazuh.WazuhError as exc:
        data['error'] = str(exc)
        if now - data.get('updated', 0) > KEEP:
            data['computers'] = {}
    worst = ['healthy', 'missing', 'attention', 'compromised']
    states = {}
    for computer in data.get('computers', {}).values():
        if computer['address']:
            # two agents with one address, an old one was not removed: the one that answers counts
            old = states.get(computer['address'])
            if old is None or old == 'missing' or computer['state'] != 'missing' and worst.index(computer['state']) > worst.index(old):
                states[computer['address']] = computer['state']
    old = {x['address']: x['state'] for x in before.get('computers', {}).values() if x.get('address')}
    data['states'] = states
    write(data)
    with open(path('endpoint_events.jsonl'), 'a') as handle:
        for key, computer in data.get('computers', {}).items():
            was = (before.get('computers', {}).get(key) or {}).get('state')
            if computer['state'] == 'compromised' and was != 'compromised' and computer['address']:
                handle.write(json.dumps({'time': now, 'src': computer['address'], 'name': computer['name'], 'detail': computer['reasons'][0]}) + '\n')
    if states != before.get('states', old) and follow():
        apply()
    return data


def status(config):
    data = read()
    order = {'compromised': 0, 'attention': 1, 'missing': 2, 'healthy': 3}
    rows = sorted(data.get('computers', {}).values(), key=lambda x: (order[x['state']], x['name'].lower()))
    return {'enabled': config['enabled'], 'indexer': bool(config['indexer']), 'updated': data.get('updated'), 'asked': data.get('asked'), 'error': data.get('error') or '', 'notes': data.get('notes') or [], 'computers': rows,
            'followed': followed()}


def main(argv):
    config = settings()
    command = argv[1] if len(argv) > 1 else 'status'
    if command == 'run':
        with open(path('endpoint.lock'), 'w') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return 0
            run(config)
        return 0
    if command == 'test':
        parts = []
        for name, url, kind, user, password, question in (
                ('server API', config['url'], wazuh.Server, config['user'], config['password'], lambda x: next(iter(x.all('/agents?select=id')), None)),
                ('indexer', config['indexer'], wazuh.Indexer, config['indexer_user'], config['indexer_password'], lambda x: x.count('wazuh-states-vulnerabilities*', [], ['vulnerability.id']))):
            if not url and name == 'indexer':
                continue
            problem = wazuh.problem(url)
            if not problem:
                try:
                    question(kind(url, user, password, config['verify'], 15))
                except wazuh.WazuhError as exc:
                    problem = str(exc)
            if problem:
                parts.append('%s: %s' % (name, problem))
        print(json.dumps({'status': 'failed' if parts else 'ok', 'message': '; '.join(parts)}))
        return 0
    print(json.dumps(status(config)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
