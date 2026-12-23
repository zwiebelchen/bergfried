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

    Addresses of applications, learned from DNS.

    Blocking an application works by name (DNS, TLS/QUIC server name).
    Sending it over a certain gateway or limiting its bandwidth does not: pf
    has to decide with the first packet, which only holds an address. So
    Bergfried reads the cache of Unbound ("unbound-control dump_cache") and
    puts the addresses that were answered for the names of an application
    into the pf table of the policy. This covers every client whose DNS
    questions end up at Unbound, encrypted ones (DoT, DoH, DoQ) too.

    Only policies with action "pass" use learned addresses. Blocking by them
    would hit other sites on the same servers (CDN).

      learn.json     names per policy, written by the compiler
      learned.json   {uuid: {address: last seen}}, kept for KEEP seconds
"""
import ipaddress
import json
import os
import re
import subprocess
import time

UNBOUND_CONTROL = ['/usr/local/sbin/unbound-control', '-c', '/var/unbound/unbound.conf', 'dump_cache']
KEEP = 24 * 3600
# lists with more names (categories, advertising) are not meant for routing
MAX_NAMES = 5000
MAX_ADDRESSES = 20000
RECORD = re.compile(r'^(\S+)\s+\d+\s+IN\s+(A|AAAA|CNAME)\s+(\S+)$')


def _read(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(filename, data):
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        json.dump(data, handle)
    os.replace(tmp, filename)


def names_of(resolution, limit=MAX_NAMES):
    """ :return: (names, note), names as in custom objects: "*.example.com" includes example.com """
    if not resolution.domain_count():
        return [], None
    if resolution.domain_count() > limit:
        return [], 'more than %d names, addresses are not learned' % limit
    names = set(resolution.domains)
    for item in resolution.domain_files:
        try:
            with open(item['path']) as handle:
                for line in handle:
                    line = line.split('#')[0].strip().lower()
                    if line:
                        names.add(line if line.startswith('*.') or not item.get('wildcard') else '*.' + line)
        except OSError:
            return [], 'unable to read %s' % item.get('name', item['path'])
    return sorted(names), None


def is_wanted(item):
    return item['enabled'] and item['action'] == 'pass' and item['traffic'] == 'outbound'


def prepare(policy, resolutions, state_dir, now=None):
    """
    write the names to learn, return what is known already
    :return: ({uuid: set of addresses}, {uuid: [notes]}), a uuid for every learning policy
    """
    wanted = {}
    notes = {}
    for item in policy['policies']:
        # "measure": time for an application (lib/apptime.py)
        if not (is_wanted(item) or item.get('measure')) or item['uuid'] not in resolutions:
            continue
        names, note = names_of(resolutions[item['uuid']])
        if note:
            notes[item['uuid']] = [note]
        if names:
            wanted[item['uuid']] = names
    filename = os.path.join(state_dir, 'learn.json')
    if wanted or os.path.isfile(filename):
        if _read(filename) != wanted:
            _write(filename, wanted)
    now = now or time.time()
    learned = _read(os.path.join(state_dir, 'learned.json'))
    result = {}
    measured = {x['uuid'] for x in policy['policies'] if x.get('measure')}
    for uuid in set(wanted) - measured:
        result[uuid] = set(x for x, seen in learned.get(uuid, {}).items() if now - seen < KEEP)
        if not result[uuid] and not resolutions[uuid].steer:
            notes.setdefault(uuid, []).append(
                'no address of these names seen yet, they are learned when clients ask the DNS of this firewall')
    return result, notes


def parse_cache(lines):
    """ :return: ({name: set of addresses}, {name: alias target}) """
    addresses = {}
    aliases = {}
    for line in lines:
        if line.startswith('END_RRSET_CACHE'):
            break       # the message cache only refers to the records ("name IN CNAME 0")
        match = RECORD.match(line.strip())
        if match is None:
            continue
        name = match.group(1).lower().rstrip('.')
        if match.group(2) == 'CNAME':
            aliases[name] = match.group(3).lower().rstrip('.')
            continue
        try:
            address = ipaddress.ip_address(match.group(3))
        except ValueError:
            continue
        # answers of blocklists (0.0.0.0) and internal hosts are no applications
        if address.is_global and not address.is_multicast:
            addresses.setdefault(name, set()).add(str(address))
    return addresses, aliases


def resolve_name(name, addresses, aliases):
    """ addresses of a name in the cache, aliases (CNAME) followed """
    result = set()
    for _ in range(12):
        result |= addresses.get(name, set())
        if name not in aliases:
            break
        name = aliases[name]
    return result


def match(names, addresses, aliases):
    """ :return: addresses of everything in the cache that belongs to the names """
    exact = set(x for x in names if not x.startswith('*.'))
    wild = set(x[2:] for x in names if x.startswith('*.'))
    result = set()
    for name in set(addresses) | set(aliases):
        labels = name.split('.')
        if name in exact or any('.'.join(labels[i:]) in wild for i in range(len(labels))):
            result |= resolve_name(name, addresses, aliases)
    return result


def dump_cache(run=subprocess.run):
    try:
        result = run(UNBOUND_CONTROL, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return result.stdout.split('\n') if result.returncode == 0 else []


def asked_names(seconds, db_path=None, now=None):
    """ names that clients asked recently and got an answer for, from the query log of Unbound """
    from .report import UNBOUND_DB, _connection, _rows
    db_path = db_path or UNBOUND_DB
    if not os.path.isfile(db_path):
        return set()
    try:
        with _connection(db_path) as db:
            if db.connection is None:
                return set()
            rows = _rows(db.connection, "SELECT DISTINCT domain FROM query WHERE time >= ? AND action = 0 "
                                        "AND client NOT IN ('127.0.0.1', '::1')", [int((now or time.time()) - seconds)])
    except Exception:
        return set()
    return set(str(x['domain']).lower().rstrip('.') for x in rows)


def look_up(names, server='127.0.0.1', port=53, limit=100):
    """
    Names that are part of any DNSBL policy are never cached by Unbound: ask
    for them. :return: answers in the format of the cache dump
    """
    try:
        import dns.message
        import dns.query
        import dns.rdatatype
    except ImportError:
        return []
    lines = []
    for name in sorted(names)[:limit]:
        for kind in ('A', 'AAAA'):
            try:
                answer = dns.query.udp(dns.message.make_query(name, kind), server, timeout=2, port=port)
            except Exception:
                continue
            for rrset in answer.answer:
                for record in rrset:
                    lines.append('%s 60 IN %s %s' % (rrset.name, dns.rdatatype.to_text(rrset.rdtype), record.to_text()))
    return lines


def missing_names(state_dir, lines, asked):
    """ asked names that belong to a policy but are not in the cache """
    wanted = _read(os.path.join(state_dir, 'learn.json'))
    exact = set(x for names in wanted.values() for x in names if not x.startswith('*.'))
    wild = set(x[2:] for names in wanted.values() for x in names if x.startswith('*.'))
    addresses, aliases = parse_cache(lines)
    result = set()
    for name in asked:
        labels = name.split('.')
        if (name in exact or any('.'.join(labels[i:]) in wild for i in range(len(labels)))) and \
                name not in addresses and name not in aliases:
            result.add(name)
    return result


def learn(state_dir, lines, now=None):
    """
    one round: read the cache, remember addresses
    :return: set of policies (uuid) with new or expired addresses
    """
    now = now or time.time()
    wanted = _read(os.path.join(state_dir, 'learn.json'))
    filename = os.path.join(state_dir, 'learned.json')
    learned = _read(filename)
    addresses, aliases = parse_cache(lines) if wanted else ({}, {})
    changed = set()
    result = {}
    for uuid, names in wanted.items():
        old = learned.get(uuid, {})
        current = {x: seen for x, seen in old.items() if now - seen < KEEP}
        current.update({x: int(now) for x in match(names, addresses, aliases)})
        if len(current) > MAX_ADDRESSES:
            current = dict(sorted(current.items(), key=lambda x: -x[1])[:MAX_ADDRESSES])
        if set(current) != set(old):
            changed.add(uuid)
        result[uuid] = current
    if result != learned:
        _write(filename, result)
    return changed
