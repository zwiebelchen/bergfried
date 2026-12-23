#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Files that are shared with the world and programs with access to mail and files in
    Microsoft 365 (lib/m365.py) and Google Workspace (lib/gworkspace.py), called by
    configd. With "google" in front everything is about Google Workspace:

      run              every hour, continues where the last one stopped
      status           JSON for the page
      accept <id>      this one is wanted (again: it is not any more)
"""
import fcntl
import json
import os
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import STATE_DIR, gworkspace, identity_entra, m365  # noqa: E402
from lib.events import EventStore, FIELDS  # noqa: E402

FOLDER = os.environ.get('BERGFRIED_M365_DIR', '/var/db/bergfried/m365')
NAMES = {'m365': 'Microsoft 365', 'google': 'Google Workspace'}
EVENTS_DB = os.path.join(STATE_DIR, 'events.db')


def settings(service='m365'):
    config = identity_entra.settings()
    try:
        node = ET.parse(identity_entra.CONFIG).getroot().find('./OPNsense/BergfriedIdentity')
    except (OSError, ET.ParseError):
        node = None

    def on(name, default):
        value = node.findtext(name) if node is not None else None
        return (value if value is not None else default) == '1'
    if service == 'google':
        text = {x: ((node.findtext('google_' + x) if node is not None else '') or '').strip() for x in ('admin', 'secret')}
        key = gworkspace.key_of(text['secret'])
        return {'m365': on('google_enabled', '0'), 'personal': True, 'admin': text['admin'], 'key': key, 'ready': bool(text['admin'] and key)}
    return dict(config, m365=on('m365_enabled', '0'), personal=on('m365_personal', '1'), ready=all(config[x] for x in ('tenant', 'client', 'secret')))


def folder(service):
    return FOLDER if service == 'm365' else os.path.join(os.path.dirname(FOLDER), service)


def read(name, service='m365'):
    try:
        with open(os.path.join(folder(service), name)) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(name, data, service='m365'):
    # names of files can be confidential, too
    os.makedirs(folder(service), mode=0o700, exist_ok=True)
    path = os.path.join(folder(service), name)
    with os.fdopen(os.open(path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as handle:
        json.dump(data, handle)
    os.replace(path + '.tmp', path)


def events(state, now, service='m365'):
    """ what is new since the last run """
    result = []
    for key in state['new']:
        if key.startswith('app/'):
            app = next((x for x in state['apps'] if x['id'] == key[4:]), None)
            text = app and '%s: the program "%s" may now use %s' % (NAMES[service], app['name'], ', '.join((app['roles'] + app['scopes'])[:6]))
        else:
            item = state['files'].get(key)
            text = item and '%s: %s can now be opened by %s' % (NAMES[service], item['name'], 'everybody with the link' if any(x['kind'] == 'anyone' for x in item['links']) else item['links'][0]['who'])
        if text:
            host = {'m365': ('sharepoint.com', 'entra.microsoft.com'), 'google': ('drive.google.com', 'admin.google.com')}[service][key.startswith('app/')]
            result.append(dict({x: None for x in FIELDS}, time=now, layer='cloud', action='alert', dst=host, severity=2, detail=text[:500],
                               user=(state['files'].get(key) or {}).get('by') or None))
    return result


def run(config, graph=None, now=None, service='m365'):
    now = now or time.time()
    state = read('state.json', service)
    if not config['m365']:
        for name in ('state.json', 'accepted.json'):
            if os.path.exists(os.path.join(folder(service), name)):
                os.unlink(os.path.join(folder(service), name))
        return {}
    if not config['ready']:
        return {}
    kind = gworkspace if service == 'google' else m365
    state = kind.Scan(graph or (gworkspace.Google if service == 'google' else m365.Graph)(config), state, config['personal'], now).run()
    found = events(state, now, service)
    if found:
        store = EventStore(EVENTS_DB)
        store.add(found)
        store.close()
    write('state.json', state, service)
    return state


def status(config, service='m365'):
    state, accepted = read('state.json', service), read('accepted.json', service)
    rows = [dict(v, id=k, accepted=k in accepted) for k, v in (state.get('files') or {}).items()]
    worst = lambda x: (x['accepted'], not any(y['kind'] == 'anyone' for y in x['links']), not any(y['write'] for y in x['links']), -x['first'])  # noqa: E731
    apps = [dict(x, accepted='app/' + x['id'] in accepted) for x in state.get('apps') or []]
    return {'enabled': config['m365'], 'ready': config['ready'], 'time': state.get('time'), 'busy': bool(state.get('busy')), 'complete': bool(state.get('complete')), 'places': len(state.get('drives') or {}),
            'error': state.get('error') or '', 'notes': state.get('notes') or [], 'total': len(rows), 'files': sorted(rows, key=worst)[:2000], 'apps': sorted(apps, key=lambda x: x['accepted'])}


def main(argv):
    service = 'm365'
    if len(argv) > 1 and argv[1] == 'google':
        service, argv = 'google', argv[1:]
    command = argv[1] if len(argv) > 1 else 'status'
    if command == 'run':
        os.makedirs(folder(service), mode=0o700, exist_ok=True)
        with open(os.path.join(folder(service), 'lock'), 'w') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return 0
            run(settings(service), service=service)
        return 0
    if command == 'accept' and len(argv) > 2:
        accepted = read('accepted.json', service)
        if accepted.pop(argv[2], None) is None:
            accepted[argv[2]] = time.time()
        write('accepted.json', accepted, service)
        print(json.dumps({'status': 'ok'}))
        return 0
    print(json.dumps(status(settings(service), service)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
