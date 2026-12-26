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

    Quarantine: isolate a client automatically when an event shows that it is
    infected or attacking (like a FortiGate automation stitch with the action
    "quarantine"). The client goes into the pf table bergfried_quarantine for
    the configured time; bergfried_firewall() blocks everything it sends on
    the selected interfaces except DNS to this firewall, its open connections
    are cut. Own networks of the firewall and the exceptions are never
    quarantined.

    Triggers (events of lib/events.py):
      threat  contact to a botnet server or malware domain (threat protection)
      ips     Suricata alert with severity 1
      av      malware found in a download (c-icap/ClamAV)
      dpi     protocol blocked by deep packet inspection
      endpoint  computer that reported an attack to Wazuh
      incident  several signs together make a serious incident (lib/incidents.py)
"""
import ipaddress
import json
import os
import subprocess
import syslog
import time

from .files import write
from .threat import UUID_OUT

TABLE = 'bergfried_quarantine'
PFCTL = '/sbin/pfctl'


def _networks(values):
    result = []
    for value in values:
        try:
            result.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return result


class Quarantine:
    def __init__(self, state_dir, settings, local_networks=(), exclude=(), pfctl=PFCTL):
        self.state_dir = state_dir
        self.settings = settings
        self.file = os.path.join(state_dir, 'quarantine.json')
        self.table_file = os.path.join(state_dir, 'quarantine.txt')
        self.local = _networks(local_networks)
        self.exclude = _networks(list(exclude) + list(settings.get('exclude', [])))
        self.pfctl = pfctl
        try:
            with open(self.file) as handle:
                self.hosts = json.load(handle)
        except (OSError, ValueError):
            self.hosts = {}
        # released by hand, so that the other firewall of a pair does not isolate them again
        self.released, self.changed, self.fresh = {}, False, []
        try:
            with open(os.path.join(state_dir, 'quarantine_released.json')) as handle:
                self.released = {k: v for k, v in json.load(handle).items() if v > time.time() - 8 * 86400}
        except (OSError, ValueError, AttributeError):
            pass

    def learn(self, data, now=None):
        """ high availability: who is isolated on the other firewall, and who was released there """
        now = now or time.time()
        if not data:
            return
        for address, when in (data.get('released') or {}).items():
            if isinstance(when, (int, float)) and when > self.released.get(address, 0):
                self.released[address] = when
                if self.hosts.get(address, {}).get('since', when) < when:
                    del self.hosts[address]
                    self.changed = True
        for address, host in (data.get('quarantine') or {}).items():
            if not (isinstance(host, dict) and all(isinstance(host.get(x), (int, float)) for x in ('since', 'until'))) or not self.settings.get('enabled') or not self.allowed(address):
                continue
            if host['until'] <= now or host['since'] <= self.released.get(address, 0):
                continue
            if address not in self.hosts:
                self.hosts[address] = {'since': host['since'], 'until': host['until'], 'reason': str(host.get('reason') or '')[:500], 'user': host.get('user')}
                self.fresh.append(address)
                self.changed = True
            elif host['until'] > self.hosts[address]['until']:
                self.hosts[address]['until'] = host['until']

    def trigger(self, event):
        """ the client an event incriminates, None when it is no trigger """
        triggers = self.settings.get('triggers', [])
        layer = event.get('layer')
        if 'threat' in triggers and event.get('policy_uuid') == UUID_OUT and event.get('action') == 'block':
            return event.get('src'), 'contact to %s (threat protection)' % event.get('dst')
        if 'threat' in triggers and layer in ('dns', 'sni') and \
                (event.get('policy') or '').startswith('Threat protection'):
            return event.get('src'), 'contact to %s (threat protection)' % event.get('dst')
        if 'ips' in triggers and layer == 'ips' and int(event.get('severity') or 9) == 1:
            return event.get('src'), 'IPS: %s' % event.get('detail')
        if 'av' in triggers and layer == 'av':
            return event.get('src'), 'malware %s' % event.get('detail')
        if 'sandbox' in triggers and layer == 'sandbox':
            return event.get('src'), event.get('detail')
        if 'endpoint' in triggers and layer == 'endpoint':
            return event.get('src'), event.get('detail')
        if 'incident' in triggers and layer == 'incident':
            return event.get('src'), event.get('detail')
        if 'dpi' in triggers and layer == 'dpi' and event.get('action') == 'block':
            return event.get('src'), 'protocol %s' % event.get('detail')
        return None

    def allowed(self, address):
        """ may this address be quarantined? only clients of the own networks, no exceptions """
        try:
            addr = ipaddress.ip_address(address)
        except (TypeError, ValueError):
            return False
        if any(addr.version == n.version and addr in n for n in self.exclude):
            return False
        return any(addr.version == n.version and addr in n for n in self.local)

    def process(self, events, now=None):
        """ :return: new events (quarantine, release) """
        now = now or time.time()
        result = []
        new = self.fresh
        if self.settings.get('enabled'):
            for event in events:
                found = self.trigger(event)
                if found is None or not self.allowed(found[0]):
                    continue
                address, reason = found
                until = now + self.settings.get('minutes', 60) * 60
                current = self.hosts.get(address)
                if current is None:
                    new.append(address)
                    self.hosts[address] = {'since': now, 'until': until, 'reason': reason, 'user': event.get('user')}
                    result.append({'time': now, 'layer': 'quarantine', 'action': 'quarantine', 'src': address,
                                   'user': event.get('user'), 'detail': reason})
                else:
                    current['until'] = max(current['until'], until)
        for address in [a for a, h in self.hosts.items() if h['until'] <= now or not self.settings.get('enabled')]:
            result.append({'time': now, 'layer': 'quarantine', 'action': 'release', 'src': address,
                           'user': self.hosts[address].get('user'), 'detail': 'time over'})
            del self.hosts[address]
        self.save()
        if result or self.changed:
            self.apply(new)
        return result

    def release(self, address, now=None):
        if self.hosts.pop(address, None) is None:
            return None
        self.released[address] = now or time.time()
        self.save()
        self.apply([])
        return {'time': now or time.time(), 'layer': 'quarantine', 'action': 'release', 'src': address,
                'detail': 'released by hand'}

    def save(self):
        # the table first: without space on the disk the isolation matters more than the reason for it
        for filename, content, backup in ((self.table_file, ''.join('%s\n' % x for x in sorted(self.hosts)), False), (self.file, self.hosts, True),
                                          (os.path.join(self.state_dir, 'quarantine_released.json'), self.released, False)):
            try:
                write(filename, content, backup=backup, in_place=True)
            except OSError as exc:
                syslog.syslog(syslog.LOG_ERR, 'bergfried: quarantine not saved: %s' % exc)

    def apply(self, new):
        if not self.pfctl:
            return
        subprocess.run([self.pfctl, '-t', TABLE, '-T', 'replace', '-f', self.table_file],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        for address in new:
            # cut what is open already, the table only stops new connections
            subprocess.run([self.pfctl, '-k', address], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)
