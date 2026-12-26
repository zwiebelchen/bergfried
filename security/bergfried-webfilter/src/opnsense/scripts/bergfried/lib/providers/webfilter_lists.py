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

    Download and cache domain lists for the Bergfried web filter providers.

    Rules for every list source (fair use, same spirit as os-geoblock):
      - a list is downloaded at most once per 24 hours, also when forced;
        lists of threats every 4 hours, most phishing is new today
      - after a failure the next attempt follows at the earliest after 1 hour,
        then after 2, 4, ... at most 24 hours; the last good list stays
      - a list that has suddenly lost half of its entries is not taken for
        three days: most likely something is broken there
      - nothing is loaded again when a new file has the same entries
      - If-Modified-Since or If-None-Match is sent, unchanged lists are not transferred again
      - only lists used by an enabled policy are downloaded at all
"""
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import syslog
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = '0.1'
USER_AGENT = 'OPNsense-bergfried-webfilter/%s' % VERSION
MIN_INTERVAL = 24 * 3600
THREAT_INTERVAL = 4 * 3600
DAY = 24 * 3600
# fewer entries than this may come and go
SMALL, PATIENCE = 1000, 3 * DAY
RETRY_AFTER_FAILURE = 3600
TIMEOUT = 60
DOMAIN = re.compile(r'^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,62}\.)+[a-z0-9-]{2,63})$')

# "name/path", anything after the name: under the name alone the whole service would be gone
LINK = re.compile(r'^(?![0-9.]+/[0-9]{1,2}$)((?:[a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}|\d{1,3}(?:\.\d{1,3}){3})(:\d{1,5})?(/[!-~]*[A-Za-z0-9][!-~]*)$')


def fetch(url, last_modified=None):
    """ :return: (status, payload, last_modified), or "etag <...>" from servers without the time (GitHub) """
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    if (last_modified or '').startswith('etag '):
        request.add_header('If-None-Match', last_modified[5:])
    elif last_modified:
        request.add_header('If-Modified-Since', last_modified)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            etag = response.headers.get('ETag')
            return response.status, response.read(), response.headers.get('Last-Modified') or ('etag ' + etag if etag else None)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, None, last_modified
        raise


def parse_plain(payload):
    """ one domain per line, comments with # """
    for line in payload.decode('utf-8', 'replace').split('\n'):
        yield line.split('#')[0].strip()


def parse_ut1(category):
    """ UT1 archives: <category>/domains inside a tar.gz """
    def parser(payload):
        with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as tar:
            for member in tar.getmembers():
                if member.isfile() and member.name.rstrip('/').endswith('%s/domains' % category):
                    data = tar.extractfile(member).read()
                    yield from parse_plain(data)
                    return
    return parser


def parse_links(payload):
    """ rules for AdGuard, "||name/path^$all"; whole names are in the lists of domains """
    for line in payload.decode('utf-8', 'replace').split('\n'):
        line = line.strip()
        if line.startswith('||') and '/' in line:
            name, _, path = re.sub(r'\^?(\$[a-z,]+)?$', '', line[2:]).partition('/')
            yield '%s/%s' % (name.lower(), urllib.parse.quote(path.replace('&amp;', '&'), safe="%/:=&?~#+!$,;'@()*[]|"))


def parse_link_names(payload):
    """ the other half of it: rules for whole names, "||name^$all" """
    for line in payload.decode('utf-8', 'replace').split('\n'):
        line = line.strip()
        if line.startswith('||') and '/' not in line:
            yield re.sub(r'\^?(\$[a-z,]+)?$', '', line[2:])


class ListStore:
    def __init__(self, state_dir, prefix, interval=MIN_INTERVAL):
        self.interval = interval
        self.base = os.path.join(state_dir, 'lists', prefix)
        self.prefix = prefix

    def path(self, key):
        return os.path.join(self.base, '%s.txt' % key)

    def _meta_file(self, key):
        return os.path.join(self.base, '%s.json' % key)

    def meta(self, key):
        try:
            with open(self._meta_file(key)) as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return {}

    def _save_meta(self, key, meta):
        tmp = self._meta_file(key) + '.tmp'
        with open(tmp, 'w') as handle:
            json.dump(meta, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._meta_file(key))

    def available(self, key):
        return os.path.isfile(self.path(key))

    def due(self, key, now=None):
        """ may this list be downloaded now? """
        now = now or time.time()
        meta = self.meta(key)
        pause = min(DAY, RETRY_AFTER_FAILURE * 2 ** min(5, max(0, meta.get('failures', 1) - 1)))
        if now - meta.get('last_attempt', 0) < pause and meta.get('error'):
            return False
        # another firewall downloads this list for us (lib/share.py of os-bergfried): only when it does not do so any more
        patience = 3600 if meta.get('shared') else 0
        # the job runs once an hour, some seconds earlier or later
        return now - meta.get('last_success', 0) >= self.interval + patience - 300

    def refresh(self, key, url, parser=parse_plain, kind='domain'):
        """
        download the list when due
        :param kind: domain, ip (addresses and networks) or link (name and path)
        :return: True when the content changed
        """
        os.makedirs(self.base, exist_ok=True)
        if not self.due(key):
            return False
        meta = self.meta(key)
        meta['last_attempt'] = time.time()
        try:
            status, payload, last_modified = fetch(url, meta.get('last_modified') if self.available(key) else None)
            if status == 304:
                meta.update(last_success=time.time(), error=None, failures=0, shared=None)
                self._save_meta(key, meta)
                return False
            domains = set()
            for entry in parser(payload):
                if kind == 'link':
                    if LINK.match(entry):
                        domains.add(entry)
                    continue
                entry = entry.lower().rstrip('.')
                if kind == 'ip':
                    try:
                        network = ipaddress.ip_network(entry.split()[0] if entry else '', strict=False)
                    except ValueError:
                        continue
                    # half the internet in a list is a mistake, 0.0.0.0/0 would block everything
                    if network.is_global and network.prefixlen >= (8 if network.version == 4 else 16):
                        domains.add(str(network))
                elif DOMAIN.match(entry):
                    domains.add(entry[2:] if entry.startswith('*.') else entry)
            if not domains:
                raise ValueError('list is empty')
            before = meta.get('count', 0)
            if before > SMALL and len(domains) < before / 2 and time.time() - meta.get('last_success', 0) < PATIENCE:
                raise ValueError('only %d of %d entries are left, the last list stays' % (len(domains), before))
            text = ''.join('%s\n' % x for x in sorted(domains))
            digest = hashlib.sha256(text.encode()).hexdigest()
            same = self.available(key) and digest == meta.get('digest')
            if not same:
                tmp = self.path(key) + '.tmp'
                with open(tmp, 'w') as handle:
                    handle.write(text)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, self.path(key))
            meta.update(last_success=time.time(), last_modified=last_modified, error=None, failures=0, count=len(domains), digest=digest, shared=None)
            self._save_meta(key, meta)
            if same:
                return False
            syslog.syslog(syslog.LOG_NOTICE, 'bergfried: list %s:%s updated (%d entries)' % (
                self.prefix, key, len(domains)))
            return True
        except Exception as exc:
            meta.update(error=str(exc), failures=meta.get('failures', 0) + 1)
            self._save_meta(key, meta)
            syslog.syslog(syslog.LOG_ERR, 'bergfried: list %s:%s download failed (%s)' % (self.prefix, key, exc))
            return False

    def domain_file(self, key):
        """ Resolution.domain_files entry, None when not downloaded yet """
        if not self.available(key):
            return None
        meta = self.meta(key)
        return {
            'path': self.path(key),
            'wildcard': True,
            'count': meta.get('count', 0),
            'name': '%s:%s' % (self.prefix, key),
            # part of the compiled DNS policies, so a changed list reloads the DNSBL
            'version': meta.get('digest') or meta.get('last_modified') or int(os.path.getmtime(self.path(key)))
        }

    def link_file(self, key, title):
        """ Resolution.link_files entry """
        meta = self.meta(key)
        return {'path': self.path(key), 'count': meta.get('count', 0), 'name': title,
                'version': meta.get('digest') or int(os.path.getmtime(self.path(key)))}


def used_keys(policy, prefix):
    """ keys of a prefix used by enabled policies """
    result = set()
    for item in policy['policies']:
        if item['enabled']:
            for selector in item['selectors']:
                if selector.startswith(prefix + ':'):
                    result.add(selector.split(':', 1)[1])
    return result
