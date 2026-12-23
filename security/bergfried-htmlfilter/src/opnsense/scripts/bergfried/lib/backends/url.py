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
"""
import ipaddress
import json
import os
import re

EXTRA = True
OUTPUT = '/var/db/bergfried-htmlfilter/url_rules.json'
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
        if item['users']:
            addresses, user_notes = policy['members_of'](item['users'])
            notes += user_notes
            nets = [ipaddress.ip_network(x, strict=False) for x in networks]
            hosts = {x: ipaddress.ip_network(x, strict=False) for x in addresses}
            return sorted(x for x, h in hosts.items() if not nets or any(h.version == n.version and h.subnet_of(n) for n in nets))
        return networks or None

    def compile(self, policy, resolutions, resolver, state_dir):
        self.security_notes = {}
        result = []
        plugins = policy.get('extensions', {})
        for item in policy.get('security', []) if policy['enabled'] else []:
            if not item['enabled'] or not item['urls'].strip():
                continue
            notes = self.security_notes.setdefault(item['uuid'], [])
            rules, wrong = parse(item['urls'])
            if wrong:
                notes.append('URL rules: line not understood: %s' % ' | '.join(wrong[:3]))
            for name, title in (('BergfriedTls', 'TLS inspection'), ('BergfriedHtmlFilter', 'the HTML filter')):
                if str((plugins.get(name) or {}).get('enabled')) != '1':
                    notes.append('URL rules need %s, it is switched off' % title)
            if item['schedule']:
                notes.append('URL rules ignore the schedule')
            networks = self._networks(policy, item, resolver, notes)
            if rules and networks != []:
                result.append({'name': item['name'], 'networks': networks or ['0.0.0.0/0', '::/0'], 'log': item['log'],
                               'rules': rules})
        content = json.dumps({'policies': result}, indent=1, ensure_ascii=False)
        try:
            with open(self.output) as handle:
                if handle.read() == content:
                    return {}, False
        except OSError:
            if not result:
                return {}, False
        os.makedirs(os.path.dirname(self.output), exist_ok=True)
        # read by bergfried-icapd (nobody), the umask of configd is 027
        os.chmod(os.path.dirname(self.output), 0o755)
        with open(self.output + '.tmp', 'w') as handle:
            handle.write(content)
        os.chmod(self.output + '.tmp', 0o644)
        os.replace(self.output + '.tmp', self.output)
        # bergfried-icapd looks every few seconds, nothing to reload
        return {}, False
