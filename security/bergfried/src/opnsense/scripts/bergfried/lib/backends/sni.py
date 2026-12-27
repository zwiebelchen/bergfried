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
    connections and on the host of HTTP requests, so applications are recognised
    whatever DNS server a client uses. The rules are written to
    /usr/local/etc/suricata/rules/bergfried.rules, which the intrusion detection of OPNsense installs like any other local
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
import ipaddress
import os

from .dns import MAX_EXCEPTIONS
from ..files import write
from ..learn import names_of

RULES_FILE = '/usr/local/etc/suricata/rules/bergfried.rules'
DATASET_DIR = '/usr/local/etc/suricata/bergfried'
SID_BASE = 3000000000
SID_RANGE = 90000000

MAX_RULES = 40000
# up to this many names per policy: one rule per name, above: datasets
DATASET_THRESHOLD = 200
# allowed names that are left out of the rules of one policy
MAX_NEGATIONS = 60
# names in datasets of all policies together (memory, about 150 bytes each); setting sni_max_names
MAX_NAMES = 1500000
# labels stripped in front of a "*.domain" entry: www.a.b.example.com is found below example.com
MAX_DEPTH = 9
# where a name can be read
BUFFERS = (('tls', 'tls.sni;'), ('quic', 'quic.sni;'), ('http', 'http.host;'))
# "www.example.com." is the same name, and web servers answer to it
UNDOTTED = 'pcrexform:"^(.+?)\\.?$"; '


def _match(entry):
    """ sticky buffer match for one domain entry """
    entry = entry.lower()
    if entry.startswith('*.'):
        return 'dotprefix; content:".%s"; endswith; nocase;' % entry[2:]
    return 'content:"%s"; startswith; endswith; nocase;' % entry


def _valid(entry):
    return entry and all(c.isalnum() or c in '.-_*' for c in entry) and '"' not in entry and ';' not in entry


UNSEEN = ('lo0', 'loopback', 'openvpn', 'wireguard', 'enc0')


def _covers(wide, entry):
    """ is everything that matches the second entry also matched by the first? """
    if not wide.startswith('*.'):
        return wide == entry
    bare = entry[2:] if entry.startswith('*.') else entry
    return bare == wide[2:] or bare.endswith(wide[1:])


class _Index:
    """ which allowed names have something in common with a selection, quick for a million entries """
    def __init__(self, entries):
        self.wild = set(x[2:] for x in entries if x.startswith('*.'))
        self.plain = set(x[2:] if x.startswith('*.') else x for x in entries)
        self.parents = None

    def relevant(self, names):
        if names and self.parents is None:
            self.parents = set()
            for name in self.plain:
                labels = name.split('.')
                self.parents.update('.'.join(labels[i:]) for i in range(1, len(labels)))
        result = []
        for entry in names:
            bare = entry[2:] if entry.startswith('*.') else entry
            labels = bare.split('.')
            if bare in self.plain or \
                    entry.startswith('*.') and bare in self.parents or any('.'.join(labels[i:]) in self.wild for i in range(len(labels))):
                result.append(entry)
        return result


def _networks(texts):
    return [ipaddress.ip_network(x, strict=False) for x in texts or ['0.0.0.0/0', '::/0']]


def _inside(net, others):
    return any(net.version == x.version and net.subnet_of(x) for x in others)


def _areas(networks, names, scoped):
    """
    Clients of a rule, divided by what is allowed for them.
    :param names: allowed for everybody, scoped: [(networks, names)] allowed for some
    :return: [(networks, networks left out, allowed names)]
    """
    areas = [(networks, [], sorted(set(names)))]
    for some, allowed in scoped:
        result = []
        for inside, outside, known in areas:
            both = [a if _inside(a, [b]) else b for a in inside for b in some if a.version == b.version and a.overlaps(b)]
            both = [x for x in both if not _inside(x, outside)]
            if not both:
                result.append((inside, outside, known))
                continue
            without = outside + both
            rest = [x for x in inside if not _inside(x, [y for v in (4, 6) for y in ipaddress.collapse_addresses(z for z in without if z.version == v)])]
            if rest:
                result.append((rest, without, known))
            result.append((both, outside, sorted(set(known) | set(allowed))))
        areas = result
    return areas


def _source(inside, outside):
    """ addresses in the notation of Suricata """
    everything = {str(x) for x in inside} >= {'0.0.0.0/0', '::/0'}
    outside = [x for v in (4, 6) for x in ipaddress.collapse_addresses(z for z in outside if z.version == v)
               if any(x.version == y.version and x.overlaps(y) for y in inside)]
    if everything and not outside:
        return 'any'
    return '[%s]' % ','.join([str(x) for x in inside] + ['!%s' % x for x in outside])


def _but(buffer, names):
    """ none of these names """
    # with "http.host" Suricata 7 ignores a rule's only pattern when it is negated, so there is one that always fits
    some = ' content:"."; startswith;' if buffer == 'http.host;' else ''
    return ''.join(' %s dotprefix;%s content:!".%s"; %sendswith; nocase;' % (buffer, some, x[2:].lower() if x.startswith('*.') else x.lower(), '' if x.startswith('*.') else 'startswith; ')
                   for x in names)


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
            # Allowlist and pass policies are left out of the drop rules. A pass rule would be simpler, but it also ends
            # the intrusion detection for the connection: allowed does not mean harmless.
            allowed = set(x.lower() for x in policy.get('allowlist', []))
            for item in policy['policies']:
                if item['enabled'] and item['action'] == 'pass' and item['traffic'] == 'outbound' \
                        and item['uuid'] in resolutions:
                    allowed.update(resolutions[item['uuid']].domains)
                    if not item.get('scoped'):
                        allowed.update(names_of(resolutions[item['uuid']], MAX_EXCEPTIONS)[0])
            always = sorted(x for x in allowed if _valid(x))
            scoped = []
            for item in policy['policies']:
                if item['enabled'] and item.get('scoped') and item['action'] == 'pass' and item['uuid'] in resolutions:
                    networks = resolver.resolve(item['network'])
                    if networks is not None and networks != ['0.0.0.0/32', '::/128']:
                        scoped.append((_networks(networks), [x for x in names_of(resolutions[item['uuid']], MAX_EXCEPTIONS)[0] if _valid(x)]))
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
                index = _Index(entries)
                general, more = index.relevant(always), [(n, index.relevant(x)) for n, x in scoped]
                areas = _areas(_networks(networks), general, [x for x in more if x[1]])
                action = 'reject' if item['action'] == 'reject' else 'drop'
                label = (item['description'] or 'policy %d' % item['sequence']).replace('"', "'").replace(';', ',')
                if max(len(x[2]) for x in areas or [((), (), ())]) > MAX_NEGATIONS:
                    notes.append('TLS/QUIC layer: only the first %d allowed names inside of this selection count, the others '
                                 'are only allowed by DNS' % MAX_NEGATIONS)
                if len(entries) <= DATASET_THRESHOLD:
                    for number, (inside, outside, names) in enumerate(areas):
                        names = names[:MAX_NEGATIONS]
                        for entry in entries:
                            if any(_covers(x, entry) for x in names):
                                continue
                            for proto, buffer in BUFFERS:
                                rules.append('%s %s %s any -> any any (msg:"Bergfried: %s %s"; %s %s%s sid:%d; rev:1;)' % (
                                    action, proto, _source(inside, outside), label, entry, buffer, UNDOTTED + _match(entry),
                                    _but(buffer, [x for x in names if _covers(entry, x)]),
                                    self._sid('|'.join([item['uuid'], proto, entry] + ([str(number)] if number else [])))))
                elif names_used + len(entries) > max_names:
                    status[item['uuid']] = {'entries': 0, 'warnings': notes + [
                        'TLS/QUIC layer: more than %d names in all policies (Settings), this policy is only '
                        'enforced by DNS' % max_names]}
                    continue
                else:
                    names_used += len(entries)
                    for number, (inside, outside, names) in enumerate(areas):
                        rules.extend(self._dataset_rules(item, entries, action, _source(inside, outside), label, datasets,
                                                         names[:MAX_NEGATIONS], number))
                status[item['uuid']] = {'entries': len(entries), 'warnings': notes + self._ids_warnings(policy, item)}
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
            write(self.rules_file, content)
        return status, changed or dataset_changed

    def _dataset_rules(self, item, entries, action, source, label, datasets, names=(), number=0):
        """ a fixed number of rules for any number of names """
        exact = sorted(x for x in entries if not x.startswith('*.'))
        wild = sorted(x[2:] for x in entries if x.startswith('*.'))
        rules = []
        for kind, listed in (('e', exact), ('w', wild)):
            if not listed:
                continue
            digest = hashlib.sha1('\n'.join(listed).encode()).hexdigest()[:10]
            name = 'bf_%s_%s_%s' % (item['uuid'].replace('-', '')[:12], kind, digest)
            filename = 'bergfried-%s.lst' % name[3:]
            path = os.path.join(self.dataset_dir, filename)
            datasets[filename] = ''.join('%s\n' % base64.b64encode(x.encode()).decode() for x in listed)
            # about 150 bytes per name, at least 16 MB; hash rows about one per two names
            memcap = max(16, (len(listed) * 150) // (1024 * 1024) + 16)
            hashsize = 4096
            while hashsize < len(listed) // 2 and hashsize < 4194304:
                hashsize *= 2
            lookup = 'dataset:isset,%s,type string,load %s,memcap %dmb,hashsize %d;' % (name, path, memcap, hashsize)
            # exact names: the server name itself; "*.domain": the name and each of its parents
            transforms = [UNDOTTED] if kind == 'e' else [UNDOTTED] + [
                'pcrexform:"^(?:[^.]+\\.){%d}([^.]+\\..+?)\\.?$"; ' % depth for depth in range(1, MAX_DEPTH + 1)]
            for depth, transform in enumerate(transforms):
                for proto, buffer in BUFFERS:
                    rules.append('%s %s %s any -> any any (msg:"Bergfried: %s (%d names)"; %s to_lowercase; %s%s%s '
                                 'sid:%d; rev:1;)' % (
                                     action, proto, source, label, len(entries), buffer, transform, lookup, _but(buffer, names),
                                     self._sid('|'.join([item['uuid'], proto, kind, str(depth)] + ([str(number)] if number else [])))))
        return rules

    def _write_datasets(self, datasets):
        """ dataset files next to the rules; files of earlier runs are removed """
        directory = self.dataset_dir
        changed = False
        for filename, content in datasets.items():
            path = os.path.join(directory, filename)
            if not os.path.isfile(path):
                write(path, content)
                changed = True
        for path in glob.glob(os.path.join(directory, 'bergfried-*.lst')):
            if os.path.basename(path) not in datasets:
                os.unlink(path)
                changed = True
        return changed
