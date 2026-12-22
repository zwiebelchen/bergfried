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

    Logon sessions of os-bergfried-identity (like the FSSO user list of a
    FortiGate): one user per address, the newest logon wins. A session ends
    when its timeout passes without a new event for this user and address,
    or when it is removed by hand.

    /var/db/bergfried/identity/
      spool/*.json     events written by the API (agents), processed here
      sessions.json    {address: {user, domain, dc, workstation, event, first, last}}
      groups.json      {group (lower case): {name, dn, members: [user ...], synced}}
      agents.json      {dc: {last_seen, version, events}}
      state.json       what was last handed to the policies
"""
import fcntl
import hashlib
import ipaddress
import json
import os
import time

BASE = '/var/db/bergfried/identity'
# never users: system accounts and the windows manager sessions
BUILTIN_IGNORE = {'anonymous logon', 'system', 'local service', 'network service', 'krbtgt', '-', ''}
BUILTIN_IGNORE_PREFIXES = ('dwm-', 'umfd-', 'font driver host', 'window manager')
# sessions of local users: they last exactly as long as the connection
LOCAL_SOURCES = ('openvpn', 'ipsec', 'captiveportal')


def _read_json(filename, default):
    try:
        with open(filename) as handle:
            data = json.load(handle)
            return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def _write_json(filename, data):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        json.dump(data, handle, indent=1, sort_keys=True)
    os.replace(tmp, filename)


def normalize_user(user):
    """ DOMAIN\\user, user@domain.tld, User -> user """
    user = (user or '').strip().lower()
    if '\\' in user:
        user = user.split('\\', 1)[1]
    if '@' in user:
        user = user.split('@', 1)[0]
    return user


def normalize_address(address):
    """ ::ffff:192.0.2.1 -> 192.0.2.1; None for anything that is no client """
    try:
        addr = ipaddress.ip_address((address or '').strip().split('%')[0])
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return None
    return str(addr)


class IdentityStore:
    def __init__(self, base=None):
        self.base = base or os.environ.get('BERGFRIED_IDENTITY_DIR', BASE)
        self.spool = os.path.join(self.base, 'spool')

    def path(self, name):
        return os.path.join(self.base, name)

    def lock(self):
        os.makedirs(self.base, exist_ok=True)
        handle = open(self.path('.lock'), 'w')
        fcntl.flock(handle, fcntl.LOCK_EX)
        return handle

    def sessions(self):
        return _read_json(self.path('sessions.json'), {})

    def groups(self):
        """ directory groups, merged with the local groups of OPNsense (local_groups.json) """
        merged = _read_json(self.path('groups.json'), {})
        for key, group in _read_json(self.path('local_groups.json'), {}).items():
            if key in merged:
                merged[key] = dict(merged[key], members=sorted(set(merged[key].get('members') or [])
                                                             | set(group.get('members') or [])))
            else:
                merged[key] = group
        return merged

    def save_local_groups(self, groups):
        if groups != _read_json(self.path('local_groups.json'), {}):
            _write_json(self.path('local_groups.json'), groups)

    def sync_local(self, logons, ignore=(), now=None):
        """
        local users (VPN, captive portal) are logged on exactly while connected:
        replace all local sessions with the current connections; they win over
        an agent logon at the same address
        :param logons: [{user, address, source}]
        :return: number of local sessions
        """
        now = now or time.time()
        ignore = set(normalize_user(x) for x in ignore)
        sessions = self.sessions()
        old = {a: s for a, s in sessions.items() if s.get('source') in LOCAL_SOURCES}
        for address in old:
            del sessions[address]
        count = 0
        for logon in logons:
            user = normalize_user(logon.get('user'))
            address = normalize_address(logon.get('address'))
            if address is None or self.ignored(user, ignore):
                continue
            before = old.get(address)
            first = before['first'] if before and before['user'] == user else now
            sessions[address] = {
                'user': user, 'domain': '', 'workstation': '', 'event': 0,
                'dc': logon['source'], 'source': logon['source'], 'first': first, 'last': now,
            }
            count += 1
        if sessions != dict(self.sessions()):
            _write_json(self.path('sessions.json'), sessions)
        return count

    def agents(self):
        return _read_json(self.path('agents.json'), {})

    @staticmethod
    def ignored(user, ignore):
        return (user in BUILTIN_IGNORE or user.endswith('$') or user.startswith(BUILTIN_IGNORE_PREFIXES)
                or user in ignore)

    def process(self, timeout_minutes=480, ignore=(), now=None):
        """
        merge the spooled events, expire old sessions
        :return: number of events used
        """
        now = now or time.time()
        ignore = set(normalize_user(x) for x in ignore)
        sessions = self.sessions()
        agents = self.agents()
        used = 0
        files = sorted(os.listdir(self.spool)) if os.path.isdir(self.spool) else []
        for name in files:
            filename = os.path.join(self.spool, name)
            batch = _read_json(filename, {})
            dc = str(batch.get('dc') or 'unknown')[:64]
            agent = agents.setdefault(dc, {'events': 0})
            agent['last_seen'] = max(agent.get('last_seen', 0), float(batch.get('received') or now))
            agent['version'] = str(batch.get('version') or '')[:32]
            agent['address'] = str(batch.get('remote') or '')[:64]
            for event in batch.get('events') or []:
                if not isinstance(event, dict):
                    continue
                user = normalize_user(event.get('user'))
                address = normalize_address(event.get('ip'))
                if address is None or self.ignored(user, ignore):
                    continue
                try:
                    when = min(float(event.get('time') or now), now)
                except (TypeError, ValueError):
                    when = now
                if when < now - timeout_minutes * 60:
                    continue
                current = sessions.get(address)
                if current and current.get('source') in LOCAL_SOURCES:
                    # a VPN or portal user is connected at this address right now
                    continue
                if current and current['user'] == user:
                    current['last'] = max(current['last'], when)
                    current['dc'] = dc
                elif current is None or when >= current['last']:
                    # a new user at this address replaces the old one
                    sessions[address] = {
                        'user': user,
                        'domain': str(event.get('domain') or '')[:64].lower(),
                        'workstation': str(event.get('workstation') or '')[:64].lower(),
                        'event': int(event.get('id') or 0),
                        'dc': dc,
                        'first': when,
                        'last': when,
                    }
                used += 1
                agent['events'] = agent.get('events', 0) + 1
            os.unlink(filename)
        for address in [x for x, s in sessions.items()
                        if s.get('source') not in LOCAL_SOURCES and s['last'] + timeout_minutes * 60 < now]:
            del sessions[address]
        _write_json(self.path('sessions.json'), sessions)
        _write_json(self.path('agents.json'), agents)
        return used

    def remove_all(self):
        if self.sessions():
            _write_json(self.path('sessions.json'), {})

    def remove(self, address):
        sessions = self.sessions()
        if sessions.pop(address, None) is None:
            return False
        _write_json(self.path('sessions.json'), sessions)
        return True

    def resolve(self, entries):
        """
        :param entries: ["user:jdoe", "group:Marketing"]
        :return: (sorted addresses as networks, warnings)
        """
        sessions = self.sessions()
        groups = self.groups()
        users = set()
        warnings = []
        for entry in entries:
            prefix, _, name = entry.partition(':')
            if prefix == 'user':
                users.add(normalize_user(name))
            elif prefix == 'group':
                group = groups.get(name.strip().lower())
                if group is None:
                    warnings.append('group "%s" is neither a local group nor read from the directory yet' % name)
                    continue
                if group.get('error'):
                    warnings.append('group "%s": %s' % (name, group['error']))
                users.update(group.get('members') or [])
        addresses = []
        for address, session in sessions.items():
            if session['user'] in users:
                addresses.append('%s/%d' % (address, 128 if ':' in address else 32))
        return sorted(addresses), warnings

    def fingerprint(self, policy_entries):
        """ what the policies see: changes only when a relevant address changes """
        digest = hashlib.sha1()
        for entries in sorted(policy_entries):
            digest.update(json.dumps([entries, self.resolve(list(entries))[0]]).encode())
        return digest.hexdigest()

    def state(self):
        return _read_json(self.path('state.json'), {})

    def save_state(self, state):
        _write_json(self.path('state.json'), state)
