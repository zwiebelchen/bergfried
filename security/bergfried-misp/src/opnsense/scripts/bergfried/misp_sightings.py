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

    Report hits back to MISP ("sightings"): the indicators of this server that
    turned up in the event log of Bergfried since the last run (cron, every
    five minutes, only when switched on).

    Sent are the indicator as it is known to MISP, the time and the name of
    this firewall. Never the client, the user or a full web address. The same
    indicator is reported once an hour at most.
"""
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import syslog
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import POLICY_FILE, STATE_DIR  # noqa: E402
from lib.config import load_policy  # noqa: E402
from lib.providers import misp  # noqa: E402

REPEAT = 3600
MAX_AGE = 86400
MAX_PER_RUN = 200
MAX_EVENTS = 50000
SIGNATURE = re.compile(r'MISP\.Event-\d+\.([0-9a-f]{16})')


def _lines(filename):
    try:
        with open(filename) as handle:
            return [x.strip() for x in handle if x.strip()]
    except OSError:
        return []


class Indicators:
    """ everything the last query returned, asked by address, name or signature """

    def __init__(self, provider, clamav_dir=None):
        self.networks = {}
        for line in _lines(provider.path('ip')):
            net = ipaddress.ip_network(line)
            self.networks.setdefault((net.version, net.max_prefixlen - net.prefixlen), {})[
                int(net.network_address) >> (net.max_prefixlen - net.prefixlen)] = \
                str(net.network_address) if net.prefixlen == net.max_prefixlen else line
        self.names = set(_lines(provider.path('domain')))
        self.hashes = {}
        for extension in ('hdb', 'hsb'):
            for line in _lines(os.path.join(clamav_dir or misp.CLAMAV_DIR, 'bergfried-misp.%s' % extension)):
                value = line.split(':')[0]
                self.hashes[value[:16]] = value

    def find(self, event):
        """ the indicators an event contains """
        result = set()
        match = SIGNATURE.search(event['detail'] or '') if event['layer'] == 'av' else None
        if match and match.group(1) in self.hashes:
            result.add(self.hashes[match.group(1)])
        for value in (event['src'], event['dst']) if event['layer'] != 'av' else ():
            try:
                address = ipaddress.ip_address(value or '')
                for (version, shift), networks in self.networks.items():
                    if version == address.version and int(address) >> shift in networks:
                        result.add(networks[int(address) >> shift])
            except ValueError:
                labels = str(value).lower().rstrip('.').split('.')
                if '.'.join(labels) in self.names:
                    result.add('.'.join(labels))
                for i in range(len(labels) - 1):
                    if '*.' + '.'.join(labels[i:]) in self.names:
                        result.add('.'.join(labels[i:]))
                        break
        return result


def report(provider, state_dir, now=None):
    """ :return: number of sightings sent """
    now = now or time.time()
    state_file = os.path.join(state_dir, 'lists', misp.PREFIX, 'sightings.json')
    if not provider.settings['enabled'] or not provider.settings['sightings']:
        if os.path.isfile(state_file):
            os.unlink(state_file)
        return 0
    try:
        with open(state_file) as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        state = {}
    database = os.path.join(state_dir, 'events.db')
    if not os.path.isfile(database):
        return 0
    db = sqlite3.connect('file:%s?mode=ro' % database, uri=True, timeout=30)
    db.row_factory = sqlite3.Row
    try:
        highest = db.execute('SELECT COALESCE(MAX(id), 0) FROM events').fetchone()[0]
        last = state.get('last_id', highest)        # first run: only what happens from now on
        if last > highest:
            last = 0        # the event log was deleted
        events = db.execute('SELECT id, time, layer, src, dst, detail FROM events WHERE id > ? AND time > ? '
                            'ORDER BY id LIMIT ?', (last, now - MAX_AGE, MAX_EVENTS)).fetchall()
    finally:
        db.close()
    seen = {k: v for k, v in (state.get('seen') or {}).items() if now - v < REPEAT}
    found = {}
    if events:
        indicators = Indicators(provider)
        for event in events:
            for value in indicators.find(event):
                found[value] = max(found.get(value, 0), event['time'])
    sent, error = 0, None
    for value, when in sorted(found.items(), key=lambda x: x[1]):
        if value in seen or sent >= MAX_PER_RUN:
            continue
        try:
            answer = misp.call(provider.settings, '/sightings/add', {
                'values': [value], 'type': '0', 'timestamp': int(when), 'source': 'Bergfried %s' % socket.gethostname()})
        except RuntimeError as exc:
            error = str(exc)
            if 'HTTP 403' in error:
                error = 'HTTP 403: the role of the MISP user needs the permission to add sightings'
            break
        # MISP answers with status 200 and a text when the indicator was removed in the meantime
        if isinstance(answer, dict) and 'Could not add' not in str(answer.get('message', '')):
            sent += 1
        seen[value] = now
    state.update(seen=seen, error=error, sent=state.get('sent', 0) + sent)
    if sent:
        state['last_sent'] = now
    if error is None:
        state['last_id'] = events[-1]['id'] if len(events) == MAX_EVENTS else highest
    else:
        # the same events again next time
        state['last_id'] = last
        syslog.syslog(syslog.LOG_ERR, 'bergfried: MISP sightings: %s' % error)
    misp._write_changed(state_file, json.dumps(state))
    os.chmod(state_file, 0o600)
    return sent


def main():
    print('OK %d sightings' % report(misp.Provider(load_policy(POLICY_FILE), STATE_DIR), STATE_DIR))
    return 0


if __name__ == '__main__':
    sys.exit(main())
