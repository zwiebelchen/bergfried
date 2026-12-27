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

    URL rules of the security policies (os-bergfried-htmlfilter): translated
    for bergfried-icapd, which reads the file again when it changes. Users and
    groups become the addresses where they are logged on.

    One rule per line, "block" or "allow" in front (block when missing):

        example.com            the site and its subdomains
        example.com/games      this address and everything below it
        *.example.net/*.exe    * stands for any text

    Lists of single malicious addresses ("threat:malware-links") are copied
    next to the rules, bergfried-icapd may not read the folder of the lists.

    Names that the policies block (up to MAX_NAMES per policy): DNS and the
    TLS/QUIC layer see the name in the handshake, a request inside of the
    connection can be for another one.
"""
import ipaddress
import json
import os
import re
import shutil

from ..learn import names_of

EXTRA = True
OUTPUT = '/var/db/bergfried-htmlfilter/url_rules.json'
LINKS = ('threat:malware-links', 'threat:phishing-links')
MAX_NAMES = 5000
LINE = re.compile(r'^(?:(block|allow)\s+)?(?:https?://)?([a-z0-9*][a-z0-9*._-]*)(/\S*)?$', re.I)


def parse(text):
    """ :return: ([[action, host, path]], [lines that make no sense]) """
    rules, wrong = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = LINE.match(line)
        if match is None:
            wrong.append(line)
            continue
        rules.append([(match.group(1) or 'block').lower(), match.group(2).lower().rstrip('.'), match.group(3) or ''])
    return rules, wrong


def missing(policy):
    """ :return: what has to be switched on to see the path of an address """
    plugins = policy.get('extensions', {})
    return [title for name, title in (('BergfriedTls', 'TLS inspection'), ('BergfriedHtmlFilter', 'the HTML filter'))
            if str((plugins.get(name) or {}).get('enabled')) != '1']


class Backend:
    name = 'url'

    def __init__(self, output=None):
        self.output = output or os.environ.get('BERGFRIED_URL_RULES', OUTPUT)
        self.security_notes = {}

    def _networks(self, policy, item, resolver, notes):
        """ [] nobody, None everybody """
        networks = resolver.resolve(item['network'])
        if networks is None:
            notes.append('URL rules: network "%s" can not be translated' % item['network'])
            return []
        if item.get('users'):
            addresses, user_notes = policy['members_of'](item['users'])
            notes += user_notes
            nets = [ipaddress.ip_network(x, strict=False) for x in networks]
            hosts = {x: ipaddress.ip_network(x, strict=False) for x in addresses}
            return sorted(x for x, h in hosts.items() if not nets or any(h.version == n.version and h.subnet_of(n) for n in nets))
        return networks or None

    def _links(self, policy, resolutions, resolver):
        """ :return: (lists for bergfried-icapd, status of the policies, files to copy {name: source}) """
        result, status, files = [], {}, {}
        for item in sorted(policy['policies'], key=lambda x: x['sequence']) if policy['enabled'] else []:
            resolution = resolutions.get(item['uuid'])
            wanted = [x for x in item['selectors'] if x in LINKS]
            if not wanted or resolution is None or not item['enabled'] or item['action'] not in ('block', 'reject') or item['traffic'] != 'outbound':
                continue
            notes = []
            if missing(policy):
                # part of the threat protection from the start, no reason for a warning there unless nothing else is in it
                if item.get('origin') != 'threat' or len(wanted) == len(item['selectors']):
                    notes.append('lists of single addresses need %s' % ' and '.join(missing(policy)))
                status[item['uuid']] = {'entries': 0, 'warnings': notes}
                continue
            networks, count = self._networks(policy, item, resolver, notes), 0
            for link in resolution.link_files if networks != [] else []:
                name = 'links-%s-%s.txt' % (os.path.basename(link['path']).rsplit('.', 1)[0], str(link['version'])[:16])
                files[name] = link['path']
                count += link['count']
                result.append({'name': item['description'] or 'policy %d' % item['sequence'], 'list': link['name'], 'count': link['count'], 'log': bool(item.get('log')),
                               'networks': networks or ['0.0.0.0/0', '::/0'], 'files': [os.path.join(os.path.dirname(self.output), name)]})
            status[item['uuid']] = {'entries': count, 'warnings': notes}
        return result, status, files

    def _names(self, policy, resolutions, resolver):
        """ :return: {names: blocked, allowed: exceptions} for bergfried-icapd, the same as in the rules for Suricata """
        blocked, allowed = [], []
        if not policy['enabled'] or missing(policy):
            return {}
        everybody = ['0.0.0.0/0', '::/0']
        if policy.get('allowlist'):
            allowed.append({'networks': everybody, 'names': sorted(policy['allowlist'])})
        for item in sorted(policy['policies'], key=lambda x: x['sequence']):
            resolution = resolutions.get(item['uuid'])
            if resolution is None or not item['enabled'] or item['traffic'] != 'outbound' or item['action'] not in ('block', 'reject', 'pass'):
                continue
            names = names_of(resolution, MAX_NAMES)[0]
            networks = self._networks(policy, item, resolver, []) if names else []
            if networks == []:
                continue
            entry = {'networks': networks or everybody, 'names': names}
            if item['action'] == 'pass':
                allowed.append(entry)
            else:
                blocked.append(dict(entry, name=item['description'] or 'policy %d' % item['sequence'], log=bool(item.get('log'))))
        return dict({'names': blocked}, **({'allowed': allowed} if allowed else {})) if blocked else {}

    def _copy(self, files):
        folder = os.path.dirname(self.output)
        for name, source in files.items():
            target = os.path.join(folder, name)
            if not os.path.isfile(target):
                shutil.copyfile(source, target + '.tmp')
                os.chmod(target + '.tmp', 0o644)
                os.replace(target + '.tmp', target)

    def _clean(self, files):
        for name in os.listdir(os.path.dirname(self.output)):
            if name.startswith('links-') and name not in files:
                os.unlink(os.path.join(os.path.dirname(self.output), name))

    def compile(self, policy, resolutions, resolver, state_dir):
        self.security_notes = {}
        result = []
        for item in policy.get('security', []) if policy['enabled'] else []:
            if not item['enabled'] or not item['urls'].strip():
                continue
            notes = self.security_notes.setdefault(item['uuid'], [])
            rules, wrong = parse(item['urls'])
            if wrong:
                notes.append('URL rules: line not understood: %s' % ' | '.join(wrong[:3]))
            for title in missing(policy):
                notes.append('URL rules need %s, it is switched off' % title)
            if item['schedule']:
                notes.append('URL rules ignore the schedule')
            networks = self._networks(policy, item, resolver, notes)
            if rules and networks != []:
                result.append({'name': item['name'], 'networks': networks or ['0.0.0.0/0', '::/0'], 'log': item['log'],
                               'rules': rules})
        links, status, files = self._links(policy, resolutions, resolver)
        names = self._names(policy, resolutions, resolver)
        content = json.dumps(dict({'policies': result}, **dict({'links': links} if links else {}, **names)), indent=1, ensure_ascii=False)
        try:
            with open(self.output) as handle:
                if handle.read() == content and all(os.path.isfile(os.path.join(os.path.dirname(self.output), x)) for x in files):
                    return status, False
        except (OSError, ValueError):
            if not result and not links and not names:
                return status, False
        os.makedirs(os.path.dirname(self.output), exist_ok=True)
        # read by bergfried-icapd (nobody), the umask of configd is 027
        os.chmod(os.path.dirname(self.output), 0o755)
        self._copy(files)
        with open(self.output + '.tmp', 'w') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(self.output + '.tmp', 0o644)
        os.replace(self.output + '.tmp', self.output)
        self._clean(files)
        # bergfried-icapd looks every few seconds, nothing to reload
        return status, False
