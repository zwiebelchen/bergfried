"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    High availability: OPNsense synchronises settings and connections. What
    Bergfried has learned goes to the other firewall as well, otherwise an
    isolated computer would be free after a failover:

      quarantine   who is isolated and who was released
      sessions     users who logged on at a domain controller (os-bergfried-identity)
      usage        data volume and minutes, every five minutes (lib/quota.py)

    Once a minute the firewall that synchronises its settings sends its own
    state over the same way (XMLRPC, etc/inc/xmlrpc/bergfried.inc) and gets the
    state of the other one as the answer. Nobody passes on what the other one
    told, so nothing goes round in circles.
"""
import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET

INBOX = 'peer.json'
STATE = 'peer_state.json'
CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
LOCAL_SOURCES = ('openvpn', 'ipsec', 'captiveportal', 'radius')
NAME = re.compile(r'^bergfried_state_\w+$')


def _read(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(filename, data):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    with os.fdopen(os.open(filename + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as handle:
        json.dump(data, handle)
    os.replace(filename + '.tmp', filename)


def wanted(config=None):
    """ does this firewall synchronise its settings to another one? """
    try:
        return bool((ET.parse(config or CONFIG).getroot().findtext('./hasync/synchronizetoip') or '').strip())
    except (OSError, ET.ParseError):
        return False


def own(state_dir, quota=None, now=None):
    """ :param quota: Quota, None: not this time """
    now = now or time.time()
    data = {'version': 1, 'quarantine': _read(os.path.join(state_dir, 'quarantine.json')), 'released': _read(os.path.join(state_dir, 'quarantine_released.json'))}
    # only what is new: a user who was logged off by hand must not come back from the other firewall
    since = _read(os.path.join(state_dir, STATE)).get('time', 0) - 300
    data['sessions'] = [{'ip': k, 'user': v['user'], 'domain': v.get('domain'), 'workstation': v.get('workstation'), 'id': v.get('event'), 'time': v['last']}
                        for k, v in _read(os.path.join(state_dir, 'identity', 'sessions.json')).items()
                        if v.get('source') not in LOCAL_SOURCES and v.get('dc') != 'other firewall' and v['last'] >= since]
    if quota is not None:
        data['usage'] = quota.exchange()
    return data


def accept(state_dir, data, quota=None, now=None):
    """ what the other one said: used at the next run of the event log, which owns these files """
    if not isinstance(data, dict) or data.get('version') != 1:
        return False
    _write(os.path.join(state_dir, INBOX), {k: data.get(k) for k in ('quarantine', 'released') if isinstance(data.get(k), dict)})
    identity = os.path.join(state_dir, 'identity')
    if data.get('sessions') and os.path.isdir(identity):
        # like the message of an agent
        _write(os.path.join(identity, 'spool', 'peer.json'), {'dc': 'other firewall', 'page': True, 'events': data['sessions']})
    if quota is not None and isinstance(data.get('usage'), dict):
        quota.exchange(data['usage'])
    _write(os.path.join(state_dir, STATE), {'time': now or time.time()})
    return True


def lists(state_dir, script):
    """ the lists of this firewall go to the other one """
    from .share import Shared, give

    def ask(command, data):
        done = subprocess.run([script], input=json.dumps({'version': 1, 'lists': [command, data]}), capture_output=True, text=True, timeout=300)
        answer = json.loads(done.stdout)
        return answer if isinstance(answer, dict) else {}
    try:
        return give(Shared(state_dir), ask)
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return 0


def inbox(state_dir):
    """ once """
    filename = os.path.join(state_dir, INBOX)
    data = _read(filename)
    if data:
        os.unlink(filename)
    return data


def talk(state_dir, script, quota=None):
    """ :return: did the other one answer? """
    try:
        done = subprocess.run([script], input=json.dumps(own(state_dir, quota)), capture_output=True, text=True, timeout=40)
        return accept(state_dir, json.loads(done.stdout), quota)
    except (ValueError, OSError, subprocess.TimeoutExpired):
        # switched off or older: everybody is alone, OPNsense tells about the connection
        return False
