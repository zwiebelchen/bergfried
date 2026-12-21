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

    Bergfried provider "ads": ad, tracking and threat blocklists by HaGeZi
    (https://github.com/hagezi/dns-blocklists, GPL-3.0), e.g. ads:multi.
    Every firewall downloads the lists it uses itself.
"""
import json
import os

from . import BaseProvider, Resolution
from .webfilter_lists import ListStore, parse_plain, used_keys

PREFIX = 'ads'
CATALOG = '/usr/local/opnsense/data/bergfried/catalog/ads.json'
URL = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/%s-onlydomains.txt'


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.store = ListStore(state_dir, PREFIX)
        catalog = os.environ.get('BERGFRIED_CATALOG_ADS', CATALOG)
        with open(catalog) as handle:
            self.known = set(json.load(handle)['items'])

    def resolve(self, key):
        if key not in self.known:
            return None
        if not self.store.available(key):
            self.store.refresh(key, URL % key, parse_plain)
        item = self.store.domain_file(key)
        if item is None:
            return Resolution(warnings=['list %s not downloaded yet (%s)' % (
                key, self.store.meta(key).get('error') or 'retry later')])
        return Resolution(domain_files=[item])

    def update(self):
        changed = False
        for key in sorted(used_keys(self.policy, PREFIX) & self.known):
            changed = self.store.refresh(key, URL % key, parse_plain) or changed
        return changed
