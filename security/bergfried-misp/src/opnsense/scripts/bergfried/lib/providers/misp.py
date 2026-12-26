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

    Bergfried provider "misp": indicators of an own MISP server
    (os-bergfried-misp), read with its REST API (/attributes/restSearch):

      misp:ip      ip-src, ip-dst (also with port) and networks
      misp:domain  domain, hostname, domain|ip (the domain)
      misp:all     both

    Hashes (sha256, sha1, md5 and filename|...) are written as a signature
    file for ClamAV. Only attributes with the flag "to_ids" count, the ones on
    a MISP warning list (public resolvers, large sites ...) are left out.
    The last answer stays in use when the server can not be reached.
"""
import ipaddress
import json
import os
import re
import ssl
import subprocess
import syslog
import time
import urllib.error
import urllib.request

from . import BaseProvider, Resolution

PREFIX = 'misp'
USER_AGENT = 'OPNsense-bergfried-misp/0.2'
CLAMAV_DIR = os.environ.get('BERGFRIED_CLAMAV_DIR', '/var/db/clamav')
CLAMDSCAN = '/usr/local/bin/clamdscan'
PAGE = 5000
MAX_PAGES = 200
TIMEOUT = 60
RETRY_AFTER_FAILURE = 900
TYPES = {
    'ip': ['ip-src', 'ip-dst', 'ip-src|port', 'ip-dst|port', 'domain|ip'],
    'domain': ['domain', 'hostname', 'hostname|port', 'domain|ip'],
    'hash': ['sha256', 'sha1', 'md5', 'filename|sha256', 'filename|sha1', 'filename|md5'],
}
DOMAIN = re.compile(r'^([a-z0-9_]([a-z0-9_-]{0,62}\.)+[a-z0-9-]{2,63})$')
HASH = re.compile(r'^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$')
# never by mistake: a network this large blocks half the internet
MIN_PREFIX = {4: 16, 6: 29}


def settings_of(policy):
    raw = (policy.get('extensions') or {}).get('BergfriedMisp') or {}

    def number(name, default, low, high):
        try:
            return max(low, min(high, int(raw.get(name) or default)))
        except ValueError:
            return default
    types = raw.get('types') if raw.get('types') is not None else 'ip,domain,hash'
    return {
        'enabled': str(raw.get('enabled', '0')) == '1' and bool(raw.get('url')) and bool(raw.get('api_key')),
        'url': str(raw.get('url') or '').rstrip('/'),
        'api_key': str(raw.get('api_key') or ''),
        'verify': str(raw.get('verify', '1')) != '0',
        'days': number('days', 30, 1, 3650),
        'hours': number('hours', 1, 1, 24),
        'tags': [x.strip() for x in str(raw.get('tags') or '').split(',') if x.strip()],
        'types': [x for x in types.split(',') if x in TYPES],
        'sightings': str(raw.get('sightings', '0')) == '1',
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """ the API key only goes to the configured server """
    def redirect_request(self, *args, **kwargs):
        return None


def call(settings, path, body):
    """ POST to the REST API, the answer as an object; RuntimeError with a readable text """
    request = urllib.request.Request(
        settings['url'] + path, data=json.dumps(body).encode(), method='POST',
        headers={'Authorization': settings['api_key'], 'Accept': 'application/json',
                 'Content-Type': 'application/json', 'User-Agent': USER_AGENT})
    context = ssl.create_default_context()
    if not settings['verify']:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return json.loads(response.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as exc:
        hint = {401: 'API key not accepted', 403: 'API key not accepted or access denied',
                404: 'no MISP at this address'}.get(exc.code, exc.reason)
        raise RuntimeError('HTTP %d: %s' % (exc.code, hint))
    except urllib.error.URLError as exc:
        raise RuntimeError(str(exc.reason))
    except ValueError:
        raise RuntimeError('the answer is not JSON, check the address of the server')


def query(settings, types, page):
    """ one page of attributes, [{'type':, 'value':, 'event_id':}] """
    body = {
        'returnFormat': 'json', 'type': types, 'to_ids': 1, 'published': 1, 'deleted': 0,
        'enforceWarninglist': 1, 'last': '%dd' % settings['days'], 'limit': PAGE, 'page': page,
    }
    if settings['tags']:
        include = [x for x in settings['tags'] if not x.startswith('!')]
        exclude = [x[1:] for x in settings['tags'] if x.startswith('!')]
        body['tags'] = dict(([('OR', include)] if include else []) + ([('NOT', exclude)] if exclude else []))
    data = call(settings, '/attributes/restSearch', body)
    attributes = (data.get('response') or {}) if isinstance(data, dict) else None
    attributes = attributes.get('Attribute') if isinstance(attributes, dict) else attributes
    if not isinstance(attributes, list):
        raise RuntimeError('unexpected answer of the server')
    return attributes


def sort_attributes(attributes, types):
    """ :return: {'ip': set, 'domain': set, 'hash': {hash: event id}} """
    result = {'ip': set(), 'domain': set(), 'hash': {}}
    for item in attributes:
        kind = str(item.get('type') or '')
        parts = str(item.get('value') or '').strip().split('|')
        if 'ip' in types and kind in TYPES['ip']:
            try:
                network = ipaddress.ip_network(parts[1 if kind == 'domain|ip' else 0].strip(), strict=False)
                if network.is_global and network.prefixlen >= MIN_PREFIX[network.version]:
                    result['ip'].add(str(network))
            except (ValueError, IndexError):
                pass
        if 'domain' in types and kind in TYPES['domain']:
            name = parts[0].strip().lower().rstrip('.')
            if DOMAIN.match(name):
                # a host name only stands for itself, a domain for everything below
                result['domain'].add(name if kind.startswith('hostname') else '*.' + name)
        if 'hash' in types and kind in TYPES['hash']:
            value = parts[-1].strip().lower()
            if HASH.match(value):
                result['hash'][value] = re.sub(r'\D', '', str(item.get('event_id') or '')) or '0'
    return result


def clamav_signatures(hashes):
    """ .hdb (MD5) and .hsb (SHA1, SHA256) lines, size unknown: needs functionality level 73 """
    lines = {'hdb': [], 'hsb': []}
    for value, event in sorted(hashes.items()):
        lines['hdb' if len(value) == 32 else 'hsb'].append('%s:*:MISP.Event-%s.%s:73\n' % (value, event, value[:16]))
    return {k: ''.join(v) for k, v in lines.items()}


def _write_changed(filename, content):
    try:
        with open(filename) as handle:
            if handle.read() == content:
                return False
    except (OSError, ValueError):
        pass
    tmp = '%s.tmp' % filename
    with open(tmp, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, filename)
    return True


def install_signatures(signatures, directory=None, run=subprocess.run):
    """ signatures next to the ones of ClamAV, the daemon reads them again """
    directory = directory or CLAMAV_DIR
    if not os.path.isdir(directory):
        return False
    changed = False
    for extension, content in signatures.items():
        filename = os.path.join(directory, 'bergfried-misp.%s' % extension)
        if content:
            changed = _write_changed(filename, content) or changed
        elif os.path.isfile(filename):
            os.unlink(filename)
            changed = True
    if changed and os.path.exists(CLAMDSCAN):
        from .. import clamav
        clamav.reload()
    return changed


class Provider(BaseProvider):
    def __init__(self, policy, state_dir):
        super().__init__(policy, state_dir)
        self.settings = settings_of(policy)
        self.base = os.path.join(state_dir, 'lists', PREFIX)
        self.meta_file = os.path.join(self.base, 'misp.json')

    def path(self, kind):
        return os.path.join(self.base, '%s.txt' % kind)

    def meta(self):
        try:
            with open(self.meta_file) as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return {}

    def due(self, now=None):
        now = now or time.time()
        meta = self.meta()
        if meta.get('error'):
            return now - meta.get('last_attempt', 0) >= RETRY_AFTER_FAILURE
        # the update runs once an hour, a little earlier must not skip an hour
        return now - meta.get('last_success', 0) >= self.settings['hours'] * 3600 - 300

    def refresh(self, force=False):
        """ :return: True when addresses or domains changed """
        if not self.settings['enabled']:
            if os.path.isfile(self.meta_file):
                # switched off: forget everything
                for kind in ('ip', 'domain'):
                    if os.path.isfile(self.path(kind)):
                        os.unlink(self.path(kind))
                os.unlink(self.meta_file)
                install_signatures({'hdb': '', 'hsb': ''})
                return True
            return False
        if not force and not self.due():
            return False
        os.makedirs(self.base, exist_ok=True)
        meta = self.meta()
        meta['last_attempt'] = time.time()
        changed = False
        try:
            types = sorted(set(x for kind in self.settings['types'] for x in TYPES[kind]))
            attributes = []
            for page in range(1, MAX_PAGES + 1):
                part = query(self.settings, types, page) if types else []
                attributes.extend(part)
                if len(part) < PAGE:
                    break
            found = sort_attributes(attributes, self.settings['types'])
            for kind in ('ip', 'domain'):
                changed = _write_changed(self.path(kind), ''.join('%s\n' % x for x in sorted(found[kind]))) or changed
            install_signatures(clamav_signatures(found['hash']))
            meta = {'last_attempt': meta['last_attempt'], 'last_success': time.time(), 'error': None,
                    'counts': {k: len(v) for k, v in found.items()}}
            syslog.syslog(syslog.LOG_NOTICE, 'bergfried: MISP: %d addresses, %d domains, %d hashes' % (
                len(found['ip']), len(found['domain']), len(found['hash'])))
        except Exception as exc:
            meta['error'] = str(exc)
            syslog.syslog(syslog.LOG_ERR, 'bergfried: MISP query failed (%s)' % exc)
        _write_changed(self.meta_file, json.dumps(meta))
        os.chmod(self.meta_file, 0o600)
        return changed

    def resolve(self, key):
        if key not in ('all', 'ip', 'domain'):
            return None
        if not self.settings['enabled']:
            return Resolution(warnings=['MISP is not set up (Firewall: Bergfried: MISP)'])
        if not os.path.isfile(self.meta_file):
            self.refresh()
        meta = self.meta()
        result = Resolution()
        if not meta.get('last_success'):
            result.warnings.append('MISP: no data yet (%s)' % (meta.get('error') or 'retry later'))
            return result
        if key in ('all', 'ip') and os.path.isfile(self.path('ip')):
            with open(self.path('ip')) as handle:
                result.networks.update(x.strip() for x in handle if x.strip())
        if key in ('all', 'domain') and os.path.isfile(self.path('domain')) and os.path.getsize(self.path('domain')):
            result.domain_files.append({
                'path': self.path('domain'), 'wildcard': False, 'count': meta.get('counts', {}).get('domain', 0),
                'name': 'misp:domain', 'version': os.stat(self.path('domain')).st_mtime_ns, 'sni': True,
            })
        return result

    def update(self):
        return self.refresh()
