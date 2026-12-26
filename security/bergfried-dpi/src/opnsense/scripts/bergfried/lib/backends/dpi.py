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

    Deep packet inspection layer (os-bergfried-dpi): writes the configuration
    of bergfried-dpid and the pf rules for its tables.

    bergfried-dpid watches a copy of the traffic of the policy interfaces,
    recognises protocols with nDPI and adds the remote address of a matching
    connection to the pf table of the policy (bergfried_dpi_<hash>), then
    kills the state. The filter rules for these tables are registered by
    bergfried_dpi_firewall() (plugins.inc.d/bergfried_dpi.inc), pf stays the
    only component that blocks. With "Decide in the data path" the daemon gets
    the packets itself (ipfw divert) and drops the connection, see
    contrib/bergfried-dpid.c.
"""
import hashlib
import json
import os
import subprocess

from ..config import steering

EXTRA = True
CONF_FILE = '/usr/local/etc/bergfried/dpid.conf'
RC_CONF = '/etc/rc.conf.d/bergfried_dpid'
RC_SCRIPT = '/usr/local/etc/rc.d/bergfried_dpid'
STATS_FILE = '/var/db/bergfried/dpi_stats.json'
INLINE_PORT = 8021       # divert socket, not a port on the network
RULE_PRIORITY = 150000   # same block as the pf layer of Bergfried


def table_name(policy):
    return 'bergfried_dpi_%s' % hashlib.sha1(policy['uuid'].encode()).hexdigest()[:16]


def _write_atomic(filename, content):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, filename)


def _read(filename):
    try:
        with open(filename) as handle:
            return handle.read()
    except (OSError, ValueError):
        return None


class Backend:
    name = 'dpi'

    def __init__(self):
        self.conf_file = os.environ.get('BERGFRIED_DPID_CONF', CONF_FILE)
        self.rc_conf = os.environ.get('BERGFRIED_DPID_RC_CONF', RC_CONF)
        # empty: do not touch the daemon (tests)
        self.rc_script = os.environ.get('BERGFRIED_DPID_RC', RC_SCRIPT)

    @staticmethod
    def settings(policy):
        raw = (policy.get('extensions') or {}).get('BergfriedDpi') or {}
        try:
            expire = max(1, min(1440, int(raw.get('block_minutes') or 60)))
        except ValueError:
            expire = 60
        return {
            'enabled': str(raw.get('enabled', '0')) == '1',
            'license': 'full' if raw.get('license') == 'full' else 'lgpl',
            'expire': expire * 60,
            'inline': str(raw.get('in_path', '0')) == '1',
            'closed': [x for x in str(raw.get('closed') or '').split(',') if x],
        }

    def compile(self, policy, resolutions, resolver, state_dir):
        """
        :return: ({policy uuid: {'entries': int, 'warnings': []}}, changed)
        """
        settings = self.settings(policy)
        enabled = settings['enabled'] and policy['enabled']
        status = {}
        lines = []
        rules = []
        devices = set()
        excludes = set()
        exclude_file = os.path.join(state_dir, 'exclude.txt')
        if policy.get('protect_local', True) and os.path.isfile(exclude_file):
            with open(exclude_file) as handle:
                excludes.update(x.strip() for x in handle if x.strip() and not x.startswith('#'))
        # allowed addresses of the settings: not inspected, never blocked
        excludes.update(policy.get('allow_addresses', []))

        for item in policy['policies']:
            if not item['enabled'] or item['uuid'] not in resolutions:
                continue
            protocols = sorted(resolutions[item['uuid']].protocols)
            if not protocols:
                continue
            if not enabled:
                status[item['uuid']] = {'entries': 0, 'warnings': [
                    'deep packet inspection is disabled (Firewall: Bergfried: Deep packet inspection)']}
                continue
            notes = []
            # pass: nothing is blocked, the protocol is reported (log) and its
            # next connections take the gateway or shaper of the policy
            watch = item['action'] == 'pass'
            local = resolver.resolve(item['network'])
            if local is None:
                status[item['uuid']] = {'entries': 0, 'warnings': [
                    'DPI layer: local network "%s" can not be translated' % item['network']]}
                continue
            if item['ipprotocol'] == 'inet':
                local = [x for x in local if ':' not in x]
            elif item['ipprotocol'] == 'inet6':
                local = [x for x in local if ':' in x]
            for ifname in item['interfaces']:
                device = (policy.get('interfaces', {}).get(ifname) or {}).get('if')
                if device:
                    devices.add(device)
                    # the firewall's own networks on watched interfaces are never remote
                    excludes.update(resolver.resolve(ifname) or [])
                else:
                    notes.append('DPI layer: interface %s unknown' % ifname)
            table = table_name(item)
            kind = 'rule'
            if watch:
                kind = 'pass' if item.get('quiet') and not steering(item) else 'watch' if not steering(item) else 'steer-log' if item['log'] else 'steer'
            lines.append('%s %s %s %s' % (kind, table, ','.join(local) if local else 'any', ','.join(protocols)))
            remote = '<%s>' % table
            local_pf = item['network'] if item['network'] != 'any' else ''
            descr = 'Bergfried DPI: %s' % (item['description'] or 'policy %d' % item['sequence'])
            if watch and not steering(item):
                # observe only: events, no table and no pf rule
                rules.append({'uuid': item['uuid'], 'table': table, 'rule': None})
                status[item['uuid']] = {'entries': len(protocols), 'warnings': notes}
                continue
            rules.append({
                'uuid': item['uuid'],
                'table': table,
                'rule': dict({
                    'type': item['action'],
                    'interface': ','.join(item['interfaces']),
                    'ipprotocol': item['ipprotocol'],
                    'direction': 'in',
                    'quick': True,
                    'log': item['log'],
                    'from': local_pf if item['traffic'] == 'outbound' else remote,
                    'to': remote if item['traffic'] == 'outbound' else local_pf,
                    'descr': descr[:250],
                    '#ref': 'ui/bergfried/#policies'
                }, **dict(steering(item), **({'statetype': 'keep'} if watch else {})))
            })
            status[item['uuid']] = {'entries': len(protocols), 'warnings': notes}

        active = bool(enabled and rules and devices)
        if not active and not os.path.isfile(self.conf_file) and not any(
                resolutions[x].protocols for x in resolutions):
            # layer never used: create no files, start nothing
            return status, False

        _write_atomic(os.path.join(state_dir, 'dpi_rules.json'), json.dumps({
            'priority': RULE_PRIORITY,
            'table_dir': os.path.join(state_dir, 'dpi'),
            'rules': rules
        }, indent=2))

        # blocked while the daemon fails, only what it inspects
        closed = sorted(devices & set((policy.get('interfaces', {}).get(x) or {}).get('if') for x in settings['closed']))
        content = ''.join([
            '# AUTO GENERATED by Bergfried, DO NOT EDIT\n',
            'license %s\n' % settings['license'],
            'expire %d\n' % settings['expire'],
            'stats %s\n' % STATS_FILE,
            'events %s\n' % os.path.join(state_dir, 'dpi_events.jsonl'),
        ] + (['inline %d\n' % INLINE_PORT] + ['closed %s\n' % x for x in closed] if settings['inline'] else [])
          + ['interface %s\n' % x for x in sorted(devices)]
          + ['exclude %s\n' % x for x in sorted(excludes)]
          + ['%s\n' % x for x in lines])
        changed = _read(self.conf_file) != content
        if changed:
            _write_atomic(self.conf_file, content)
        rc_content = 'bergfried_dpid_enable="%s"\n' % ('YES' if active else 'NO')
        if _read(self.rc_conf) != rc_content:
            _write_atomic(self.rc_conf, rc_content)
            changed = True
        self._service(active, changed)
        return status, changed

    def _service(self, active, changed):
        if not self.rc_script or not os.path.isfile(self.rc_script):
            return
        running = subprocess.run([self.rc_script, 'onestatus'], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL).returncode == 0
        if not active:
            if running:
                subprocess.run([self.rc_script, 'onestop'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif changed or not running:
            # interfaces may have changed, a restart reopens the captures
            subprocess.run([self.rc_script, 'onerestart'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
