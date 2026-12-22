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

    TLS/QUIC layer: Suricata rules on the server name (SNI) of TLS and QUIC
    connections, so applications are recognised whatever DNS server a client
    uses. The rules are written to /usr/local/etc/suricata/rules/bergfried.rules,
    which the intrusion detection of OPNsense installs like any other local
    ruleset ("configctl ids reload"); Suricata itself stays untouched.

    Small selections get one rule per domain. Large ones (ads, threat lists,
    DoH servers, categories) become Suricata datasets: the names go into a
    file next to the rules, and a fixed number of rules per policy look the
    server name up in it - the exact name, and for "*.domain" entries every
    parent of the name (pcrexform strips one label after the other). The
    number of rules no longer depends on the size of the lists; what limits
    them is memory, MAX_NAMES in all.

    Dataset names carry a hash of their content: a changed list is a new
    dataset, Suricata loads it on the next rule reload and drops the old one.
    The files live in DATASET_DIR and are loaded by absolute path: OPNsense
    copies the rules into opnsense.rules and removes unknown files there.
"""
import base64
import glob
import hashlib
import os

from .dns import MAX_EXCEPTIONS
from ..learn import names_of

RULES_FILE = '/usr/local/etc/suricata/rules/bergfried.rules'
DATASET_DIR = '/usr/local/etc/suricata/bergfried'
SID_BASE = 3000000000
SID_RANGE = 90000000

MAX_RULES = 40000
# up to this many names per policy: one rule per name, above: datasets
DATASET_THRESHOLD = 200
# names in datasets of all policies together (memory, about 150 bytes each); setting sni_max_names
MAX_NAMES = 1500000
# labels stripped in front of a "*.domain" entry: www.a.b.example.com is found below example.com
MAX_DEPTH = 9


def _write_atomic(filename, content):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
    os.replace(tmp, filename)


def _match(entry):
    """ sticky buffer match for one domain entry """
    if entry.startswith('*.'):
        return 'dotprefix; content:".%s"; endswith; nocase;' % entry[2:]
    return 'content:"%s"; startswith; endswith; nocase;' % entry


def _valid(entry):
    return entry and all(c.isalnum() or c in '.-_*' for c in entry) and '"' not in entry and ';' not in entry


UNSEEN = ('lo0', 'loopback', 'openvpn', 'wireguard', 'enc0')


class SniBackend:
    name = 'sni'

    def __init__(self, rules_file=None):
        self.rules_file = rules_file or os.environ.get('BERGFRIED_SURICATA_RULES', RULES_FILE)
        default_dir = DATASET_DIR if self.rules_file == RULES_FILE else os.path.dirname(self.rules_file)
        self.dataset_dir = os.environ.get('BERGFRIED_SURICATA_DATASETS', default_dir)
        self._sids = set()

    def _sid(self, key):
        sid = SID_BASE + int(hashlib.sha1(key.encode()).hexdigest()[:8], 16) % SID_RANGE
        while sid in self._sids:
            sid += 1
        self._sids.add(sid)
        return sid

    def _ids_warnings(self, policy, item):
        ids = policy.get('ids', {})
        if not ids.get('enabled'):
            return ['Suricata is disabled (Services: Intrusion Detection), TLS/QUIC layer inactive']
        result = []
        if ids.get('mode') == 'pcap':
            result.append('Suricata runs in IDS mode (pcap): TLS/QUIC matches are only logged, use IPS mode')
        elif ids.get('mode') == 'divert':
            result.append('Suricata runs in divert mode: traffic is only inspected with divert-to firewall rules')
        # tunnels and the firewall itself never pass Suricata, DNS does the work there (page Overview)
        missing = [x for x in item['interfaces'] if x not in ids.get('interfaces', []) and x not in UNSEEN]
        if missing:
            result.append('Suricata does not inspect interface(s) %s' % ', '.join(missing))
        return result

    def _entries(self, resolution, notes):
        entries = set(x for x in resolution.domains)
        for listfile in resolution.domain_files:
            try:
                with open(listfile['path']) as handle:
                    for line in handle:
                        line = line.strip().lower()
                        if line:
                            entries.add(line if line.startswith('*.') or not listfile.get('wildcard') else '*.' + line)
            except OSError:
                notes.append('TLS/QUIC layer: unable to read %s' % listfile.get('name', listfile['path']))
        return sorted(x for x in entries if _valid(x))

    def compile(self, policy, resolutions, resolver):
        """
        :return: ({policy uuid: {'entries': int, 'warnings': []}}, changed)
        """
        status = {}
        rules = []
        datasets = {}       # file name -> content
        names_used = 0
        max_names = policy.get('sni_max_names') or MAX_NAMES
        enabled = policy.get('sni_layer') and policy['enabled']
        if enabled:
            # allowlist and pass policies first, Suricata applies pass before drop
            allowed = set(x.lower() for x in policy.get('allowlist', []))
            for item in policy['policies']:
                if item['enabled'] and item['action'] == 'pass' and item['traffic'] == 'outbound' \
                        and item['uuid'] in resolutions:
                    allowed.update(resolutions[item['uuid']].domains)
                    if not item.get('scoped'):
                        allowed.update(names_of(resolutions[item['uuid']], MAX_EXCEPTIONS)[0])
            for entry in sorted(x for x in allowed if _valid(x)):
                for proto, buffer in (('tls', 'tls.sni;'), ('quic', 'quic.sni;')):
                    rules.append('pass %s any any -> any any (msg:"Bergfried: allowed %s"; %s %s '
                                 'sid:%d; rev:1;)' % (proto, entry, buffer, _match(entry),
                                                      self._sid('pass|%s|%s' % (proto, entry))))
            blocked = set()
            scoped = [x for x in policy['policies'] if x['enabled'] and x.get('scoped') and x['action'] == 'pass'
                      and x['uuid'] in resolutions]
            for item in policy['policies']:
                if not item['enabled'] or item['uuid'] not in resolutions or item['action'] == 'pass' \
                        or item['traffic'] != 'outbound':
                    continue
                notes = []
                entries = self._entries(resolutions[item['uuid']], notes)
                if not entries:
                    continue
                networks = resolver.resolve(item['network'])
                if networks is None:
                    status[item['uuid']] = {'entries': 0, 'warnings': notes + [
                        'TLS/QUIC layer: local network "%s" can not be translated' % item['network']]}
                    continue
                if scoped:
                    blocked.update(entries)
                source = '[%s]' % ','.join(networks) if networks else 'any'
                action = 'reject' if item['action'] == 'reject' else 'drop'
                label = (item['description'] or 'policy %d' % item['sequence']).replace('"', "'").replace(';', ',')
                if len(entries) <= DATASET_THRESHOLD:
                    for entry in entries:
                        for proto, buffer in (('tls', 'tls.sni;'), ('quic', 'quic.sni;')):
                            rules.append('%s %s %s any -> any any (msg:"Bergfried: %s %s"; %s %s sid:%d; rev:1;)' % (
                                action, proto, source, label, entry, buffer, _match(entry),
                                self._sid('%s|%s|%s' % (item['uuid'], proto, entry))))
                elif names_used + len(entries) > max_names:
                    status[item['uuid']] = {'entries': 0, 'warnings': notes + [
                        'TLS/QUIC layer: more than %d names in all policies (Settings), this policy is only '
                        'enforced by DNS' % max_names]}
                    continue
                else:
                    names_used += len(entries)
                    rules.extend(self._dataset_rules(item, entries, action, source, label, datasets))
                status[item['uuid']] = {'entries': len(entries), 'warnings': notes + self._ids_warnings(policy, item)}
            rules = self._scoped_rules(scoped, resolutions, resolver, blocked) + rules
            if len(rules) > MAX_RULES:
                for item in status.values():
                    item['warnings'].append('TLS/QUIC layer: more than %d rules, layer disabled' % MAX_RULES)
                    item['entries'] = 0
                rules = []
                datasets = {}

        dataset_changed = self._write_datasets(datasets)
        content = '# AUTO GENERATED by Bergfried, DO NOT EDIT\n' + '\n'.join(rules) + '\n'
        previous = None
        if os.path.isfile(self.rules_file):
            with open(self.rules_file) as handle:
                previous = handle.read()
        elif not rules:
            # layer never used, do not create an empty ruleset
            return status, False
        changed = previous != content
        if changed:
            _write_atomic(self.rules_file, content)
        return status, changed or dataset_changed

    def _scoped_rules(self, scoped, resolutions, resolver, blocked):
        """
        exceptions for the clients of one policy. A pass rule also ends the
        intrusion detection for the connection, so only names that are
        blocked somewhere get one.
        """
        wild = set(x[2:] for x in blocked if x.startswith('*.'))
        plain = set(x[2:] if x.startswith('*.') else x for x in blocked)
        parents = set()
        for name in plain:
            labels = name.split('.')
            parents.update('.'.join(labels[i:]) for i in range(1, len(labels)))
        rules = []
        for item in scoped:
            networks = resolver.resolve(item['network'])
            if networks is None:
                continue
            source = '[%s]' % ','.join(networks) if networks else 'any'
            for entry in names_of(resolutions[item['uuid']], MAX_EXCEPTIONS)[0]:
                bare = entry[2:] if entry.startswith('*.') else entry
                labels = bare.split('.')
                if not _valid(entry) or not (bare in plain or (entry.startswith('*.') and bare in parents) or any(
                        '.'.join(labels[i:]) in wild for i in range(len(labels)))):
                    continue
                for proto, buffer in (('tls', 'tls.sni;'), ('quic', 'quic.sni;')):
                    rules.append('pass %s %s any -> any any (msg:"Bergfried: allowed %s"; %s %s sid:%d; rev:1;)' % (
                        proto, source, entry, buffer, _match(entry),
                        self._sid('%s|%s|%s' % (item['uuid'], proto, entry))))
        return rules

    def _dataset_rules(self, item, entries, action, source, label, datasets):
        """ a fixed number of rules for any number of names """
        exact = sorted(x for x in entries if not x.startswith('*.'))
        wild = sorted(x[2:] for x in entries if x.startswith('*.'))
        rules = []
        for kind, names in (('e', exact), ('w', wild)):
            if not names:
                continue
            digest = hashlib.sha1('\n'.join(names).encode()).hexdigest()[:10]
            name = 'bf_%s_%s_%s' % (item['uuid'].replace('-', '')[:12], kind, digest)
            filename = 'bergfried-%s.lst' % name[3:]
            path = os.path.join(self.dataset_dir, filename)
            datasets[filename] = ''.join('%s\n' % base64.b64encode(x.encode()).decode() for x in names)
            # about 150 bytes per name, at least 16 MB; hash rows about one per two names
            memcap = max(16, (len(names) * 150) // (1024 * 1024) + 16)
            hashsize = 4096
            while hashsize < len(names) // 2 and hashsize < 4194304:
                hashsize *= 2
            lookup = 'dataset:isset,%s,type string,load %s,memcap %dmb,hashsize %d;' % (name, path, memcap, hashsize)
            # exact names: the server name itself; "*.domain": the name and each of its parents
            transforms = [''] if kind == 'e' else [''] + [
                'pcrexform:"^(?:[^.]+\\.){%d}([^.]+\\..+)$"; ' % depth for depth in range(1, MAX_DEPTH + 1)]
            for depth, transform in enumerate(transforms):
                for proto, buffer in (('tls', 'tls.sni;'), ('quic', 'quic.sni;')):
                    rules.append('%s %s %s any -> any any (msg:"Bergfried: %s (%d names)"; %s to_lowercase; %s%s '
                                 'sid:%d; rev:1;)' % (
                                     action, proto, source, label, len(entries), buffer, transform, lookup,
                                     self._sid('%s|%s|%s|%d' % (item['uuid'], proto, kind, depth))))
        return rules

    def _write_datasets(self, datasets):
        """ dataset files next to the rules; files of earlier runs are removed """
        directory = self.dataset_dir
        changed = False
        for filename, content in datasets.items():
            path = os.path.join(directory, filename)
            if not os.path.isfile(path):
                _write_atomic(path, content)
                changed = True
        for path in glob.glob(os.path.join(directory, 'bergfried-*.lst')):
            if os.path.basename(path) not in datasets:
                os.unlink(path)
                changed = True
        return changed
