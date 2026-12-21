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

    Bergfried provider "bypass": services used to get around the own DNS and
    the filters, for the DNS enforcement of Bergfried.

      bypass:doh        servers for DNS over HTTPS/TLS/QUIC
                        (HaGeZi Encrypted DNS Bypass, GPL-3.0)
      bypass:vpn-proxy  the same plus VPN, Tor and proxy services
                        (HaGeZi Encrypted DNS/VPN/Tor/Proxy Bypass, GPL-3.0)

    Names are blocked by the DNS and the TLS/QUIC layer. The addresses of
    known DoH servers (DoH-IP-blocklists by dibdot, GPL-3.0) are blocked by
    the DNS enforcement itself (networks()), with its exceptions.
"""
import json
import os

from . import BaseProvider, Resolution
from .webfilter_lists import ListStore, parse_plain, used_keys

PREFIX = 'bypass'
CATALOG = '/usr/local/opnsense/data/bergfried/catalog/bypass.json'
DOMAIN_URL = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/%s-onlydomains.txt'
DOMAIN_LISTS = {'doh': 'doh', 'vpn-proxy': 'doh-vpn-proxy-bypass'}
IP_URL = 'https://raw.githubusercontent.com/dibdot/DoH-IP-blocklists/master/doh-ipv%d.txt'


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.store = ListStore(state_dir, PREFIX)
        catalog = os.environ.get('BERGFRIED_CATALOG_BYPASS', CATALOG)
        with open(catalog) as handle:
            self.known = set(json.load(handle)['items'])

    def _refresh_domains(self, key):
        return self.store.refresh(key, DOMAIN_URL % DOMAIN_LISTS[key], parse_plain)

    def _refresh_ips(self):
        changed = False
        for version in (4, 6):
            changed = self.store.refresh('ip%d' % version, IP_URL % version, parse_plain, kind='ip') or changed
        return changed

    def resolve(self, key):
        if key not in self.known:
            return None
        if not self.store.available(key):
            self._refresh_domains(key)
        item = self.store.domain_file(key)
        if item is None:
            return Resolution(warnings=['list %s not downloaded yet (%s)' % (
                key, self.store.meta(key).get('error') or 'retry later')])
        # encrypted DNS uses TLS/QUIC: block the server names there too
        return Resolution(domain_files=[dict(item, sni=True)])

    def networks(self, key):
        """ addresses of known DNS over HTTPS servers: (networks, warnings) """
        if key not in self.known:
            return [], ['unknown list %s' % key]
        result = []
        warnings = []
        for version in (4, 6):
            name = 'ip%d' % version
            if not self.store.available(name):
                self._refresh_ips()
            if not self.store.available(name):
                warnings.append('DoH address list IPv%d not downloaded yet (%s)' % (
                    version, self.store.meta(name).get('error') or 'retry later'))
                continue
            with open(self.store.path(name)) as handle:
                result.extend(x.strip() for x in handle if x.strip())
        return result, warnings

    def update(self):
        changed = False
        keys = used_keys(self.policy, PREFIX) & self.known
        for key in sorted(keys):
            changed = self._refresh_domains(key) or changed
        if keys:
            changed = self._refresh_ips() or changed
        return changed
