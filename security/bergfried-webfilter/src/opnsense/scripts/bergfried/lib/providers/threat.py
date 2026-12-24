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

    Bergfried provider "threat": known attackers, botnet servers and
    malware, from free lists that need no account:

      threat:c2           botnet command and control servers
                          (abuse.ch Feodo Tracker, recommended list, CC0)
      threat:drop         hijacked and criminal networks
                          (The Spamhaus Project, DROP list, free for any use)
      threat:compromised  compromised hosts seen attacking
                          (Emerging Threats, ET Open)
      threat:malware-ip   addresses without a name that deliver malware right now
                          (URLhaus of abuse.ch, CC0, by way of malware-filter)
      threat:malware      malware, phishing and scam domains
                          (HaGeZi Threat Intelligence Feeds, GPL-3.0)
      threat:malware-medium  the most important ones of them, for firewalls
                          with little memory
      threat:hosted       names of malware and fake pages, most of them below website
                          builders like pages.dev (OpenPhish, IPThreat, PhishTank, URLhaus,
                          by way of malware-filter, CC BY-SA 4.0)
      threat:malware-links   single addresses that deliver malware, under names that
                          can not be blocked as a whole like GitHub
                          (URLhaus of abuse.ch, CC0, by way of malware-filter)
      threat:phishing-links  single fake pages, for example forms at Google Docs
                          (OpenPhish, IPThreat and PhishTank by way of malware-filter, CC BY-SA 4.0)

    The path of an address is only visible in decrypted traffic: the last two are not even downloaded
    without TLS inspection and the HTML filter.

    Each firewall asks for a new version of a list every 4 hours and only loads it when there is one.
"""
import json
import os

from . import BaseProvider, Resolution
from .webfilter_lists import THREAT_INTERVAL, ListStore, parse_link_names, parse_links, used_keys

PREFIX = 'threat'
CATALOG = '/usr/local/opnsense/data/bergfried/catalog/threat.json'
SOURCES = {
    'c2': [('ip', 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt')],
    'drop': [('ip', 'https://www.spamhaus.org/drop/drop_v4.json'),
             ('ip', 'https://www.spamhaus.org/drop/drop_v6.json')],
    'compromised': [('ip', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt')],
    # names and addresses in one list, the names are in the domain lists below
    'malware-ip': [('ip', 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt')],
    'malware': [('domain', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt')],
    # 0.3 instead of 0.9 million domains, Unbound needs about 230 MB less for them
    'malware-medium': [('domain', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt')],
    # what the list above rarely knows: single customers of website builders, evil.pages.dev
    'hosted': [('name', 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-ag.txt'),
               ('domain', 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt')],
    'malware-links': [('link', 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-ag-online.txt')],
    'phishing-links': [('link', 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-ag.txt')],
}
# shown on the page that appears instead
TITLES = {'malware-links': 'URLhaus', 'phishing-links': 'OpenPhish, IPThreat, PhishTank'}


def parse_any(payload):
    """ plain lists (one entry per line, # comments) and Spamhaus JSON lines {"cidr": ...} """
    for line in payload.decode('utf-8', 'replace').split('\n'):
        line = line.strip()
        if line.startswith('{'):
            try:
                yield str(json.loads(line).get('cidr') or '')
            except ValueError:
                continue
        else:
            yield line.split('#')[0].split(';')[0].strip()


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.store = ListStore(state_dir, PREFIX, THREAT_INTERVAL)
        catalog = os.environ.get('BERGFRIED_CATALOG_THREAT', CATALOG)
        with open(catalog) as handle:
            self.known = set(json.load(handle)['items'])

    @staticmethod
    def _names(key):
        return ['%s%s' % (key, '' if i == 0 else i + 1) for i in range(len(SOURCES[key]))]

    def _needless(self, key):
        """ nobody could use this list """
        plugins = self.policy.get('extensions') or {}
        return key in TITLES and not all(str((plugins.get(x) or {}).get('enabled')) == '1' for x in ('BergfriedTls', 'BergfriedHtmlFilter'))

    def _refresh(self, key):
        changed = False
        for name, (kind, url) in zip(self._names(key), SOURCES[key]):
            changed = self.store.refresh(name, url, {'link': parse_links, 'name': parse_link_names}.get(kind, parse_any), kind='domain' if kind == 'name' else kind) or changed
        return changed

    def resolve(self, key):
        if key not in self.known or key not in SOURCES:
            return None
        if self._needless(key):
            return Resolution()
        if not all(self.store.available(x) for x in self._names(key)):
            self._refresh(key)
        result = Resolution()
        for name, (kind, url) in zip(self._names(key), SOURCES[key]):
            if not self.store.available(name):
                result.warnings.append('list %s not downloaded yet (%s)' % (
                    name, self.store.meta(name).get('error') or 'retry later'))
            elif kind == 'ip':
                with open(self.store.path(name)) as handle:
                    result.networks.update(x.strip() for x in handle if x.strip())
            elif kind == 'link':
                result.link_files.append(self.store.link_file(name, TITLES[key]))
            else:
                result.domain_files.append(dict(self.store.domain_file(name), sni=True))
        return result

    def update(self):
        changed = False
        for key in sorted(used_keys(self.policy, PREFIX) & self.known):
            changed = (not self._needless(key) and self._refresh(key)) or changed
        return changed
