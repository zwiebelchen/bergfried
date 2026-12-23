"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    State of the computers from Wazuh, open source: is its agent running, has it reported
    an attack, how many severe holes are open, how safe are its settings.

    Two interfaces of Wazuh:
      server API, port 55000    agents and the result of the security configuration
                                assessment (up to 4.x), a user with the role "readonly"
      indexer, port 9200        alerts and holes, optional, a user that may read
                                wazuh-alerts-*, wazuh-findings-* and wazuh-states-*

    4.x and 5.x name some fields and indices differently, both are understood. A part
    that a version does not have is left out, it does not make a computer look healthy:
    what was not examined is listed as such.
"""
import base64
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

STATES = {'compromised': 'reported an attack', 'attention': 'needs attention', 'healthy': 'healthy', 'missing': 'its agent does not answer'}


class WazuhError(Exception):
    def __init__(self, text, code=0):
        super().__init__(text)
        self.code = code


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def problem(url, resolve=socket.getaddrinfo):
    """ why no password goes to this address, '' when it is fine """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        return 'enter an address that begins with https://'
    try:
        found = {x[4][0].split('%')[0] for x in resolve(parts.hostname, parts.port or 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        return 'the name of the server can not be resolved (%s)' % exc
    return '' if found else 'the name of the server can not be resolved'


class Connection:
    def __init__(self, url, user, password, verify=True, timeout=30):
        self.url, self.user, self.password, self.timeout, self.token = url.rstrip('/'), user, password, timeout, None
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect(), urllib.request.ProxyHandler({}))

    def basic(self):
        return 'Basic ' + base64.b64encode(('%s:%s' % (self.user, self.password)).encode()).decode()

    def send(self, path, data=None, method=None, auth=None):
        headers = {'Authorization': auth or self.basic(), 'Accept': 'application/json'}
        if data is not None:
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.url + path, None if data is None else json.dumps(data).encode(), headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as answer:
                result = json.loads(answer.read(64 << 20))
        except urllib.error.HTTPError as exc:
            raise WazuhError({401: 'the server refuses the user or the password', 403: 'the user may not read this'}.get(exc.code, 'the server answers with %d' % exc.code), exc.code)
        except ssl.SSLError as exc:
            raise WazuhError('the certificate is not trusted (%s)' % exc)
        except (OSError, ValueError) as exc:
            reason = getattr(exc, 'reason', exc)
            raise WazuhError('the certificate is not trusted (%s)' % reason if isinstance(reason, ssl.SSLError) else 'not reachable: %s' % reason)
        if not isinstance(result, dict):
            raise WazuhError('unexpected answer')
        return result


class Server(Connection):
    """ server API """
    def get(self, path):
        if self.token is None:
            answer = self.send('/security/user/authenticate', method='POST')
            self.token = (answer.get('data') or {}).get('token')
            if not self.token:
                raise WazuhError('no token, is this the server API of Wazuh?')
        return self.send(path, auth='Bearer ' + self.token)

    def all(self, path):
        offset, step = 0, 500
        while True:
            data = self.get('%s%soffset=%d&limit=%d' % (path, '&' if '?' in path else '?', offset, step)).get('data') or {}
            rows = data.get('affected_items') or []
            yield from rows
            offset += len(rows)
            if not rows or offset >= int(data.get('total_affected_items') or 0) or offset > 50000:
                return


class Indexer(Connection):
    def count(self, index, conditions, field, limit=5000):
        """ :return: {id of the agent: number of documents}, None when there is no such index """
        result = {}
        # the name of the field is different in 4.x and 5.x
        for agent in ('agent.id', 'wazuh.agent.id'):
            query = {'size': 0, 'query': {'bool': {'filter': conditions}}, 'aggs': {'agents': {'terms': {'field': agent, 'size': limit}, 'aggs': {'top': {'top_hits': {'size': 1, '_source': field}}}}}}
            answer = self.send('/%s/_search?ignore_unavailable=true&allow_no_indices=true' % index, query)
            if (answer.get('_shards') or {}).get('total') == 0:
                return None
            for bucket in ((answer.get('aggregations') or {}).get('agents') or {}).get('buckets') or []:
                hits = ((bucket.get('top') or {}).get('hits') or {}).get('hits') or [{}]
                result[str(bucket.get('key'))] = (int(bucket.get('doc_count') or 0), hits[0].get('_source') or {})
            if result:
                break
        return result


def value(source, *paths):
    """ "rule.description" in nested or flat documents """
    for path in paths:
        node = source
        for name in path.split('.'):
            node = node.get(name) if isinstance(node, dict) else None
        if node is None and isinstance(source, dict):
            node = source.get(path)
        if node not in (None, ''):
            return str(node)
    return ''


def when(text):
    try:
        return datetime.fromisoformat(str(text).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return 0


def _address(text):
    try:
        address = ipaddress.ip_address(str(text))
        return None if address.is_loopback or address.is_unspecified else str(address)
    except ValueError:
        return None


def collect(settings, server, indexer=None, now=None):
    """ :return: ({id: computer}, [notes]) """
    now, notes, computers = now or time.time(), [], {}
    for agent in server.all('/agents?select=id,name,ip,status,lastKeepAlive,version,os.name,os.version,os.platform'):
        if agent.get('id') == '000':
            # the server itself
            continue
        system = agent.get('os') or {}
        computers[str(agent.get('id'))] = {'name': str(agent.get('name') or '')[:100], 'address': _address(agent.get('ip')), 'system': ' '.join(x for x in (system.get('name'), system.get('version')) if x)[:100],
                                           'agent': agent.get('status') or '', 'last': when(agent.get('lastKeepAlive')), 'alerts': None, 'alert': '', 'holes': None, 'score': None}
    if settings['score']:
        for key, computer in computers.items():
            try:
                scores = [int(x['score']) for x in (server.get('/sca/%s' % urllib.parse.quote(key)).get('data') or {}).get('affected_items') or [] if x.get('score') is not None]
                computer['score'] = min(scores) if scores else None
            except WazuhError as exc:
                if exc.code in (404, 405):
                    notes.append('this version of Wazuh does not offer the safety of the settings over its API')
                    break
                raise
    if indexer:
        since = {'range': {'@timestamp': {'gte': int((now - settings['hours'] * 3600) * 1000), 'format': 'epoch_millis'}}}
        parts = (
            ('alerts', 'the alerts', (('wazuh-alerts-*', [since, {'range': {'rule.level': {'gte': settings['level']}}}]),
                                      ('wazuh-findings-*', [since, # 5.x calls a failed logon "high" already
                                                                 {'terms': {'wazuh.rule.level': ['critical', 'high'] if settings['level'] < 12 else ['critical']}}]))),
            ('holes', 'the open holes', (('wazuh-states-vulnerabilities*', [{'terms': {'vulnerability.severity': ['Critical', 'critical']}}]),)))
        for name, text, places in parts:
            found = None
            for index, conditions in places:
                answer = indexer.count(index, conditions, ['rule.description', 'wazuh.rule.title', 'vulnerability.id'])
                if answer is not None:
                    found = dict(found or {}, **answer)
            if found is None:
                notes.append('%s are not in the indexer' % text)
                continue
            for key, computer in computers.items():
                number, example = found.get(key, (0, {}))
                computer[name] = number
                if name == 'alerts' and number:
                    computer['alert'] = value(example, 'rule.description', 'wazuh.rule.title')[:200]
    return computers, notes


def judge(computer, settings, now=None):
    """ :return: (state, [reasons]) """
    now = now or time.time()
    if computer['agent'] != 'active' and now - computer['last'] > settings['silent'] * 60:
        return 'missing', ['the agent has not answered since %s' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(computer['last'])) if computer['last'] else 'its installation')]
    if computer['alerts']:
        return 'compromised', ['%d severe alerts within %d hours%s' % (computer['alerts'], settings['hours'], ': ' + computer['alert'] if computer['alert'] else '')]
    reasons = []
    if settings['holes'] and (computer['holes'] or 0) >= settings['holes']:
        reasons.append('%d critical holes are open' % computer['holes'])
    if settings['score'] and computer['score'] is not None and computer['score'] < settings['score']:
        reasons.append('safety of the settings: %d of 100' % computer['score'])
    return ('attention' if reasons else 'healthy'), reasons
