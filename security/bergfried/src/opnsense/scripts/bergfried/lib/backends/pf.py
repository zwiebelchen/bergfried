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

    pf backend: one table per policy holding the resolved networks, plus one
    filter rule per policy. The rules are registered by bergfried_firewall()
    (src/etc/inc/plugins.inc.d/bergfried.inc) on every filter reload, so pf
    itself stays the single point of enforcement.

    Own networks: when "protect_local" is set, bergfried_firewall() writes the
    directly attached networks and gateways to exclude.txt on every filter
    reload. They are added to each table as negated entries ("!net"), pf's
    longest prefix match then never matches them, whatever a selection holds.

    Allowed addresses (general.allow_addresses) are left out of the tables of
    all blocking policies in the same way. That is no pass rule: the other
    rules of the firewall still decide about them.
"""
import hashlib
import ipaddress
import json
import os
import subprocess

from ..config import steering

RULE_PRIORITY = 150000   # after system rules, before floating (200000) and interface (400000) rules
PFCTL = '/sbin/pfctl'


def table_name(policy):
    """ pf table names are limited to 31 characters, derive a stable name from the full uuid """
    return 'bergfried_%s' % hashlib.sha1(policy['uuid'].encode()).hexdigest()[:16]


def allowed_networks(values):
    """ allowed addresses of the settings as networks, what can not be read is left out """
    result = []
    for value in values:
        try:
            result.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return sorted(set(result), key=lambda x: (x.version, x))


def without(entries, allowed):
    """ entries of a table without the allowed networks: smaller entries inside are dropped, larger ones get a hole """
    if not allowed:
        return entries
    single = set(str(x.network_address) for x in allowed if x.prefixlen == x.max_prefixlen)
    wide = [x for x in allowed if x.prefixlen < x.max_prefixlen]
    result = []
    for entry in entries:
        address, _, bits = entry.partition('/')
        if address in single and bits in ('', '128' if ':' in address else '32'):
            continue
        if wide:
            net = ipaddress.ip_network(entry, strict=False)
            if any(net.version == x.version and net.subnet_of(x) for x in wide):
                continue
        result.append(entry)
    return result + ['!%s' % x for x in allowed]


def merge_table(base_file, exclude_file, out_file, protect=True):
    """ table file as loaded by pf: base entries plus negated own networks """
    with open(base_file) as handle:
        entries = [x.strip() for x in handle if x.strip()]
    excludes = []
    if protect and os.path.isfile(exclude_file):
        with open(exclude_file) as handle:
            excludes = ['!%s' % x.strip() for x in handle if x.strip() and not x.startswith('#')]
    _write_atomic(out_file, ''.join('%s\n' % x for x in entries + excludes))


def _write_atomic(filename, content):
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
    os.replace(tmp, filename)


class PfBackend:
    name = 'pf'

    def __init__(self, state_dir):
        self.table_dir = os.path.join(state_dir, 'tables')
        self.rules_file = os.path.join(state_dir, 'pf_rules.json')
        self.exclude_file = os.path.join(state_dir, 'exclude.txt')

    def compile(self, policy, resolutions, learned=None):
        """
        :param policy: normalised policy (lib.config)
        :param resolutions: {policy uuid: Resolution}
        :param learned: {policy uuid: addresses learned from DNS} (lib.learn), these policies
                        get a rule even without addresses, the table fills later
        :return: {policy uuid: {'entries': int, 'warnings': []}}
        """
        os.makedirs(self.table_dir, exist_ok=True)
        status = {}
        rules = []
        tables = {}
        source_tables = {}
        statics = {}        # what the policy itself holds, without learned addresses
        allowed = allowed_networks(policy.get('allow_addresses', []))
        for item in policy['policies']:
            if not item['enabled'] or item['uuid'] not in resolutions:
                continue
            resolution = resolutions[item['uuid']]
            table = table_name(item)
            learning = item['uuid'] in (learned or {})
            static = resolution.networks | (resolution.steer if learning else set())
            networks = sorted(static | (learned[item['uuid']] if learning else set()))
            if item['ipprotocol'] == 'inet':
                networks = [x for x in networks if ':' not in x]
            elif item['ipprotocol'] == 'inet6':
                networks = [x for x in networks if ':' in x]
            status[item['uuid']] = {'entries': len(networks), 'warnings': []}
            if not networks and not learning:
                # nothing for pf (e.g. domain only policies), no empty table and rule
                status[item['uuid']]['warnings'].append('no addresses to enforce with pf')
                continue
            tables[table] = networks if item['action'] == 'pass' else without(networks, allowed)
            if learning:
                # only policies that pass
                statics[table] = sorted(static)
            local = item['network'] if item['network'] != 'any' else ''
            if item.get('source_table'):
                # users and groups: the addresses of their logon sessions
                local = '<%s>' % item['source_table']['table']
                source_tables[item['source_table']['table']] = item['source_table']['addresses']
            remote = '<%s>' % table
            descr = 'Bergfried: %s' % (item['description'] or 'policy %d' % item['sequence'])
            rules.append({
                'uuid': item['uuid'],
                'table': table,
                'file': os.path.join(self.table_dir, '%s.txt' % table),
                'pf_file': os.path.join(self.table_dir, '%s.pf' % table),
                'learning': learning,
                'static_file': os.path.join(self.table_dir, '%s.static' % table) if learning else None,
                'rule': dict({
                    'type': item['action'],
                    'interface': ','.join(item['interfaces']),
                    'ipprotocol': item['ipprotocol'],
                    'direction': 'in',
                    'quick': True,
                    'log': item['log'],
                    'from': local if item['traffic'] == 'outbound' else remote,
                    'to': remote if item['traffic'] == 'outbound' else local,
                    'statetype': 'keep' if item['action'] == 'pass' else None,
                    'descr': descr[:250],
                    '#ref': 'ui/bergfried/#policies'
                }, **steering(item))
            })
        for table, networks in list(tables.items()) + list(source_tables.items()):
            _write_atomic(os.path.join(self.table_dir, '%s.txt' % table), ''.join('%s\n' % x for x in networks))
        for table, networks in statics.items():
            _write_atomic(os.path.join(self.table_dir, '%s.static' % table), ''.join('%s\n' % x for x in networks))
        # remove tables of deleted policies
        for filename in os.listdir(self.table_dir):
            name, ext = os.path.splitext(filename)
            if ext == '.static' and name not in statics or ext in ('.txt', '.pf') and name not in tables and name not in source_tables:
                os.unlink(os.path.join(self.table_dir, filename))
        for rule in rules:
            rule['rule'] = {k: v for k, v in rule['rule'].items() if v is not None}
        _write_atomic(self.rules_file, json.dumps({
            'priority': RULE_PRIORITY,
            'protect_local': policy.get('protect_local', True),
            'exclude_file': self.exclude_file,
            'source_tables': [{'table': x, 'file': os.path.join(self.table_dir, '%s.txt' % x)}
                              for x in sorted(source_tables)],
            'rules': rules
        }, indent=2))
        return status

    def update_learned(self, uuids, learned):
        """ addresses learned since the last compilation: extend the tables of these policies, live """
        try:
            with open(self.rules_file) as handle:
                compiled = json.load(handle)
        except (FileNotFoundError, ValueError):
            return
        for rule in compiled.get('rules', []):
            if rule['uuid'] not in uuids or not rule.get('learning'):
                continue
            version = {'inet': 4, 'inet6': 6}.get(rule['rule'].get('ipprotocol'))
            addresses = [x for x in learned.get(rule['uuid'], {}) if version is None or (6 if ':' in x else 4) == version]
            with open(rule['static_file']) as handle:
                static = [x.strip() for x in handle if x.strip()]
            _write_atomic(rule['file'], ''.join('%s\n' % x for x in sorted(set(static) | set(addresses))))
        self.apply_tables(uuids)

    def apply_tables(self, uuids=None):
        """ replace live table contents without a full filter reload (data refresh) """
        try:
            with open(self.rules_file) as handle:
                compiled = json.load(handle)
        except (FileNotFoundError, ValueError):
            return
        for item in compiled.get('source_tables', []) if uuids is None else []:
            subprocess.run(
                [PFCTL, '-t', item['table'], '-T', 'replace', '-f', item['file']],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
            )
        for rule in compiled.get('rules', []):
            if uuids is not None and rule['uuid'] not in uuids:
                continue
            merge_table(rule['file'], self.exclude_file, rule['pf_file'], compiled.get('protect_local', True))
            subprocess.run(
                [PFCTL, '-t', rule['table'], '-T', 'replace', '-f', rule['pf_file']],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
            )
