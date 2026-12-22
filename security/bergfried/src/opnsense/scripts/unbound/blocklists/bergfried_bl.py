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

    Bergfried policies for the DNS blocklist (DNSBL) of Unbound.

    OPNsense loads every handler in this directory when it updates the
    DNSBL ("configctl unbound dnsbl"). This one reads the policies compiled
    by Bergfried (/var/db/bergfried/dns_policies.json) and adds them next
    to the blocklists configured under Services: Unbound DNS: Blocklist.
"""
import os
import syslog

try:
    import ujson
except ImportError:  # pragma: no cover - ujson ships with OPNsense
    import json as ujson

from . import BaseBlocklistHandler

BERGFRIED_DNS_POLICIES = '/var/db/bergfried/dns_policies.json'


class BergfriedBlocklistHandler(BaseBlocklistHandler):
    def __init__(self):
        # no ini style configuration, the base class skips a missing file
        super().__init__('/usr/local/etc/bergfried/dnsbl.conf.unused')
        self.priority = 50
        self.compiled = {}
        if os.path.isfile(BERGFRIED_DNS_POLICIES):
            try:
                with open(BERGFRIED_DNS_POLICIES) as handle:
                    self.compiled = ujson.load(handle) or {}
            except (OSError, ValueError) as exc:
                syslog.syslog(syslog.LOG_ERR, 'bergfried: unable to read %s (%s)' % (BERGFRIED_DNS_POLICIES, exc))

    def get_policies(self):
        result = []
        for policy in self.compiled.get('policies', []):
            result.append({
                'source_nets': policy.get('source_nets', []),
                'address': policy.get('address', '0.0.0.0'),
                'rcode': policy.get('rcode', 'NOERROR'),
                'description': policy.get('description', 'Bergfried'),
                'id': policy['id'],
                'passlist': '|'.join(x for x in (self.compiled.get('passlist', ''), policy.get('passlist', '')) if x)
            })
        return result

    def _entry(self, domain, wildcard):
        domain = domain.strip().lower().rstrip('.')
        if domain.startswith('*.'):
            domain, wildcard = domain[2:], True
        if domain and self.domain_pattern.match(domain):
            return domain, wildcard
        return None, wildcard

    def blocklists_iter(self):
        for policy in self.compiled.get('policies', []):
            label = policy.get('description', 'Bergfried')
            for domain in policy.get('domains', []):
                entry, wildcard = self._entry(domain, False)
                if entry:
                    yield entry, policy['id'], {'bl': label, 'wildcard': wildcard}
            for listfile in policy.get('domain_files', []):
                bl_name = '%s (%s)' % (label, listfile.get('name', 'list'))
                try:
                    with open(listfile['path']) as handle:
                        for line in handle:
                            entry, wildcard = self._entry(line, bool(listfile.get('wildcard')))
                            if entry:
                                yield entry, policy['id'], {'bl': bl_name, 'wildcard': wildcard}
                except OSError as exc:
                    syslog.syslog(syslog.LOG_ERR, 'bergfried: unable to read %s (%s)' % (listfile['path'], exc))
