"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    An hour of YouTube a day: how many minutes does everybody use an application?

    pf knows for every open connection who it belongs to, where the client wanted to
    go (also when a proxy of this firewall took it over) and how much went through.
    Compared once a minute with the addresses of the application, learned from the
    DNS (lib/learn.py): more than ENOUGH in a minute is a minute of use. Addresses
    that also belong to other names in the DNS cache at this moment do not count,
    big providers put several services on the same servers.

    When the time is over, the source "quota:" (lib/sources/quota.py) names the
    addresses of the user, and an ordinary policy blocks the application for them
    by its names. lib/quota.py blocks its addresses in addition.
"""
import json
import os
import re

from .learn import match, parse_cache

# bytes per minute in both directions: a video, a game, scrolling; not a message or what an app does in the background
ENOUGH = 100000
STATE = re.compile(r'^\S+ (?:tcp|udp|sctp) (\S+?)[:\[](\d+)\]? (?:\((\S+?)[:\[](\d+)\]?\) )?<- (\S+?)[:\[](\d+)\]?(?:\s|$)')
DETAILS = re.compile(r'age (\d+):(\d\d):(\d\d),.*? (\d+):(\d+) bytes')
OVER = 'quota_over.json'


def virtual_policies(quotas):
    """ one policy for every time limit that blocks, for the users "quota:<uuid>": empty until the time is over """
    return [{
        'uuid': 'quota-%s' % x['uuid'], 'enabled': True, 'sequence': 2, 'action': 'reject', 'traffic': 'outbound', 'interfaces': [], 'ipprotocol': 'inet46', 'network': 'any',
        'selectors': x['apps'], 'log': True, 'description': x['name'], 'origin': 'quota', 'schedule': '', 'users': ['quota:%s' % x['uuid']], 'measure': True, 'gateway': '', 'shaper_up': '',
        'shaper_down': ''} for x in quotas if x.get('apps')]


def read(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(filename, data):
    with open(filename + '.tmp', 'w') as handle:
        json.dump(data, handle)
    os.replace(filename + '.tmp', filename)


def states(text, clients, servers):
    """ "pfctl -vss" -> {(client, port, server, port): (bytes, age in seconds)} between these """
    result, key = {}, None
    for line in text.splitlines():
        if line[:1] != ' ':
            key = None
            if '<-' in line:
                found = STATE.match(line)
                if found:
                    # in brackets is what the client asked for before a redirect
                    server, port = (found[3], found[4]) if found[3] else (found[1], found[2])
                    if found[5] in clients and server in servers:
                        key = (found[5], found[6], server, port)
        elif key:
            found = DETAILS.search(line)
            if found:
                result[key] = (int(found[4]) + int(found[5]), int(found[1]) * 3600 + int(found[2]) * 60 + int(found[3]))
    return result


def servers_of(state_dir, quotas, cache):
    """ :return: {quota: addresses that belong to its applications only} """
    names, learned = read(os.path.join(state_dir, 'learn.json')), read(os.path.join(state_dir, 'learned.json'))
    addresses, aliases = parse_cache(cache)
    result = {}
    for quota in quotas:
        key = 'quota-%s' % quota['uuid']
        mine = names.get(key) or []
        exact, wild = {x for x in mine if not x.startswith('*.')}, {x[2:] for x in mine if x.startswith('*.')}

        def ours(name):
            labels = name.split('.')
            return name in exact or any('.'.join(labels[i:]) in wild for i in range(len(labels)))
        # a name that only is the target of an alias of the application is not a foreign one
        targets, todo = set(), {x for x in aliases if ours(x)}
        while todo:
            found = {aliases[x] for x in todo if x in aliases} - targets
            targets |= found
            todo = found
        foreign = set().union(*[v for k, v in addresses.items() if not ours(k) and k not in targets] or [set()])
        result[quota['uuid']] = (set(learned.get(key) or {}) | match(mine, addresses, aliases)) - foreign
    return result


def used(state_dir, servers, clients, text):
    """ :return: {quota: {client: bytes since the last time}} """
    filename = os.path.join(state_dir, 'quota_states.json')
    before = read(filename)
    now = states(text, clients, set().union(*servers.values() or [set()]))
    result = {x: {} for x in servers}
    for key, (size, age) in now.items():
        old = before.get(' '.join(key))
        # of an old connection that is new to us nobody knows when it was used
        amount = size if old is None and age <= 75 or old is not None and size < old else size - old if old is not None else 0
        for quota, addresses in servers.items():
            if amount and key[2] in addresses:
                result[quota][key[0]] = result[quota].get(key[0], 0) + amount
    write(filename, {' '.join(k): v[0] for k, v in now.items()})
    return result
