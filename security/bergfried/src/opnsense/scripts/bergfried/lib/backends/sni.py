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

    Only domains from objects and lists flagged "sni" (applications) are used,
    large lists (ads, categories) stay with the DNS layer.
"""
import hashlib
import os

RULES_FILE = '/usr/local/etc/suricata/rules/bergfried.rules'
SID_BASE = 3000000000
SID_RANGE = 90000000
MAX_RULES = 40000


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


class SniBackend:
    name = 'sni'

    def __init__(self, rules_file=None):
        self.rules_file = rules_file or os.environ.get('BERGFRIED_SURICATA_RULES', RULES_FILE)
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
        missing = [x for x in item['interfaces'] if x not in ids.get('interfaces', [])]
        if missing:
            result.append('Suricata does not inspect interface(s) %s' % ', '.join(missing))
        return result

    def _entries(self, resolution, notes):
        entries = set(x for x in resolution.domains)
        for listfile in resolution.domain_files:
            if not listfile.get('sni'):
                note = 'TLS/QUIC layer: list %s only enforced by DNS' % listfile.get('name', '')
                if note not in notes:
                    notes.append(note)
                continue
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
        enabled = policy.get('sni_layer') and policy['enabled']
        if enabled:
            # allowlist and pass policies first, Suricata applies pass before drop
            allowed = set(x.lower() for x in policy.get('allowlist', []))
            for item in policy['policies']:
                if item['enabled'] and item['action'] == 'pass' and item['traffic'] == 'outbound' \
                        and item['uuid'] in resolutions:
                    allowed.update(resolutions[item['uuid']].domains)
            for entry in sorted(x for x in allowed if _valid(x)):
                for proto, buffer in (('tls', 'tls.sni;'), ('quic', 'quic.sni;')):
                    rules.append('pass %s any any -> any any (msg:"Bergfried: allowed %s"; %s %s '
                                 'sid:%d; rev:1;)' % (proto, entry, buffer, _match(entry),
                                                      self._sid('pass|%s|%s' % (proto, entry))))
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
                source = '[%s]' % ','.join(networks) if networks else 'any'
                action = 'reject' if item['action'] == 'reject' else 'drop'
                label = (item['description'] or 'policy %d' % item['sequence']).replace('"', "'").replace(';', ',')
                for entry in entries:
                    for proto, buffer in (('tls', 'tls.sni;'), ('quic', 'quic.sni;')):
                        rules.append('%s %s %s any -> any any (msg:"Bergfried: %s %s"; %s %s sid:%d; rev:1;)' % (
                            action, proto, source, label, entry, buffer, _match(entry),
                            self._sid('%s|%s|%s' % (item['uuid'], proto, entry))))
                status[item['uuid']] = {'entries': len(entries), 'warnings': notes + self._ids_warnings(policy, item)}
            if len(rules) > MAX_RULES:
                for item in status.values():
                    item['warnings'].append('TLS/QUIC layer: more than %d rules, layer disabled' % MAX_RULES)
                    item['entries'] = 0
                rules = []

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
        return status, changed
