"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    What a rule can be for: networks, devices, users and groups this firewall
    knows, for the selection lists of the pages. Only a help for typing, other
    values can be entered as before.
"""
import ipaddress
import json
import os
import re
import xml.etree.ElementTree as ET

from . import devices as inventory
from .devicetype import GROUPS, HEALTH, NAMES

CONFIG = os.environ.get('BERGFRIED_CONFIG', '/conf/config.xml')
IDENTITY = os.environ.get('BERGFRIED_IDENTITY_DIR', '/var/db/bergfried/identity')
HTML_STATS = '/var/db/bergfried-htmlfilter/stats/stats.json'
# a comma separates entries, a colon the kind from the name
TUNNELS = {'openvpn': 'OpenVPN', 'wireguard': 'WireGuard'}
NAME = re.compile(r'[^,:]{1,128}')


def _json(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _networks(policy, resolver, root):
    result = []
    for name in policy.get('interfaces') or {}:
        if name in ('lo0', 'loopback'):
            continue
        for value in resolver.resolve(name) or []:
            network = ipaddress.ip_network(value, strict=False)
            if network.is_private and not network.is_loopback and not network.is_link_local:
                text = TUNNELS.get(name) or root.findtext('./interfaces/%s/descr' % name) or name.upper()
                result.append({'value': str(network), 'text': text, 'info': str(network)})
    return result


def _devices(state_dir, sessions, stats):
    result, names, addresses = [], {}, set()
    known = (inventory.load(state_dir) or {}).get('devices') or {}
    for item in known.values():
        names[(item.get('name') or '').lower()] = names.get((item.get('name') or '').lower(), 0) + 1
    for mac, item in known.items():
        name = item.get('name') or ''
        addresses.update(item['addresses'])
        # the name when there is only one of it, it survives a new network card
        unique = name and names[name.lower()] == 1
        result.append({'value': 'device:%s' % (name if unique else mac.replace(':', '-')), 'text': name or item.get('maker') or mac,
                       'info': ', '.join(x for x in (item['addresses'][0] if item['addresses'] else '', '' if unique else mac) if x), 'address': (item['addresses'] or [''])[0]})
    # VPN clients have no hardware address: the user follows them, the address is all there is
    for address in sorted(set(sessions) | set(stats.get('clients') or {})):
        if address not in addresses:
            user = (sessions.get(address) or {}).get('user') or ''
            result.append({'value': address, 'text': address, 'info': user, 'address': address})
    return sorted(result, key=lambda x: x['text'].lower())


def _people(sessions, identity, root):
    users, groups = {}, {}
    for node in root.findall('./system/user'):
        if node.findtext('disabled') in (None, '', '0'):
            users[node.findtext('name') or ''] = ''
    for node in root.findall('./system/group'):
        groups[node.findtext('name') or ''] = ''
    for address, item in sessions.items():
        name = item.get('user') or ''
        users[name] = ', '.join(x for x in (users.get(name), address) if x)
    for filename in ('groups.json', 'entra_groups.json', 'local_groups.json'):
        for key, item in _json(os.path.join(identity, filename)).items():
            groups.setdefault(str(item.get('name') or key) if isinstance(item, dict) else key, '')
    rows = []
    for kind, found in (('user', users), ('group', groups)):
        lower = {}
        for name in sorted(found, key=str.lower):
            if NAME.fullmatch(name):
                # "Lars" of the directory and "lars" of this firewall are the same for the rules
                item = lower.setdefault(name.lower(), {'value': '%s:%s' % (kind, name), 'text': name, 'info': ''})
                item['info'] = ', '.join(x for x in (item['info'], found[name]) if x)
        rows.append(list(lower.values()))
    return rows


def collect(policy, resolver, state_dir, sessions, stats=HTML_STATS, identity=IDENTITY):
    sessions = {k: v for k, v in (sessions or {}).items() if isinstance(v, dict)}
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        root = ET.Element('opnsense')
    users, groups = _people(sessions, identity, root)
    count = {}
    for item in ((inventory.load(state_dir) or {}).get('devices') or {}).values():
        for kind in [item.get('type')] + [k for k, v in GROUPS.items() if item.get('type') in v]:
            count[kind] = count.get(kind, 0) + 1
    kinds = [{'value': 'device:*%s' % k, 'text': v, 'info': str(count.get(k, 0))} for k, v in NAMES.items()]
    states = _json(os.path.join(state_dir, 'endpoint.json')).get('states')
    if isinstance(states, dict):
        kinds += [{'value': 'device:*%s' % k, 'text': v, 'info': str(sum(x == k for x in states.values())) if k != 'unmanaged' else ''} for k, v in HEALTH.items()]
    known = str((policy.get('extensions', {}).get('BergfriedIdentity') or {}).get('enabled')) == '1'
    # without the page Users nobody is known to be logged on, a rule for a user would do nothing
    return {'identity': known, 'networks': _networks(policy, resolver, root), 'kinds': kinds, 'users': users, 'groups': groups, 'devices': _devices(state_dir, sessions, _json(stats))}
