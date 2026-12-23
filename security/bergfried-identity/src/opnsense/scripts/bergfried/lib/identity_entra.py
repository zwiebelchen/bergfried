"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Groups of Microsoft Entra ID for policies, read with Microsoft Graph and
    the identity of a registered application (permissions "GroupMember.Read.All"
    and "User.Read.All", type application). Nested groups are included. Written
    to entra_groups.json, like the groups of the Active Directory.

    A user that is synchronised from an Active Directory is listed with both
    names, max@example.com and max@intern.example.com: a group of Entra ID
    also applies to a logon at the domain controller.
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

LOGIN = 'https://login.microsoftonline.com'
GRAPH = 'https://graph.microsoft.com/v1.0'
CONFIG = os.environ.get('BERGFRIED_CONFIG_XML', '/conf/config.xml')
MAX_PAGES = 200


class EntraError(Exception):
    pass


class GroupMissing(EntraError):
    pass


def settings(config=None):
    """ the secret stays in config.xml, no template writes it anywhere """
    try:
        node = ET.parse(config or CONFIG).getroot().find('./OPNsense/BergfriedIdentity')
    except (OSError, ET.ParseError):
        node = None
    get = (lambda x: '') if node is None else (lambda x: (node.findtext(x) or '').strip())
    return {'enabled': get('enabled') == '1' and get('entra_enabled') == '1', 'tenant': get('entra_tenant'),
            'client': get('entra_client'), 'secret': get('entra_secret')}


def fetch(request, timeout=30):
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read())
        except ValueError:
            detail = {}
        error = detail.get('error')
        text = detail.get('error_description') or (error.get('message') if isinstance(error, dict) else error) or exc.reason
        raise EntraError(str(text).splitlines()[0][:300])
    except (OSError, ValueError) as exc:
        raise EntraError('Microsoft can not be reached: %s' % exc)


class Entra:
    def __init__(self, config, fetcher=fetch):
        self.config, self.fetch, self.token = config, fetcher, None

    def get(self, url):
        if not url.startswith(GRAPH + '/'):
            # next pages are named by the answer, the token does not go anywhere else
            raise EntraError('unexpected address in an answer of Microsoft Graph')
        self.logon()
        # filters with "count" are only answered with this header
        return self.fetch(urllib.request.Request(url, headers={'Authorization': 'Bearer ' + self.token, 'ConsistencyLevel': 'eventual'}))

    def logon(self):
        if self.token is None:
            body = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': self.config['client'],
                                           'client_secret': self.config['secret'], 'scope': 'https://graph.microsoft.com/.default'})
            address = '%s/%s/oauth2/v2.0/token' % (LOGIN, urllib.parse.quote(self.config['tenant'], safe=''))
            self.token = self.fetch(urllib.request.Request(address, body.encode()))['access_token']

    def all(self, path, **query):
        url = '%s/%s?%s' % (GRAPH, path, urllib.parse.urlencode({'$' + k: v for k, v in query.items()}, safe='$,'))
        for _ in range(MAX_PAGES):
            page = self.get(url)
            yield from page.get('value') or []
            url = page.get('@odata.nextLink')
            if not url:
                return
        raise EntraError('too many answers')

    def names(self):
        return sorted((x['displayName'] for x in self.all('groups', select='displayName', top=999) if x.get('displayName')), key=str.lower)

    def group_id(self, name):
        if re.fullmatch(r'[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', name):
            return name.lower()
        found = list(self.all('groups', filter="displayName eq '%s'" % name.replace("'", "''"), select='id,displayName'))
        if not found:
            raise GroupMissing('group not found in Entra ID')
        if len(found) > 1:
            # everybody may create groups in many tenants, a second one with this name must not count
            raise EntraError('%d groups in Entra ID have this name, use the object ID' % len(found))
        return found[0]['id'].lower()

    def members(self, group):
        result = set()
        for user in self.all('groups/%s/transitiveMembers/microsoft.graph.user' % group, top=999,
                             select='userPrincipalName,accountEnabled,onPremisesSamAccountName,onPremisesDomainName'):
            if user.get('accountEnabled') is False:
                continue
            if user.get('userPrincipalName'):
                result.add(user['userPrincipalName'].lower())
            if user.get('onPremisesSamAccountName') and user.get('onPremisesDomainName'):
                result.add('%s@%s' % (user['onPremisesSamAccountName'].lower(), user['onPremisesDomainName'].lower()))
        return sorted(result)


def plain_name(name):
    """ (name, only in Entra ID?) of Marketing, Marketing@entra """
    return (name[:-6], True) if name.lower().endswith('@entra') else (name, False)


def sync(names, previous, entra, domains=(), now=None):
    """
    :param names: groups of the policies as written there
    :param domains: names of the Active Directory domains, their groups are not looked for here
    :return: ({group: {name, members, synced, error, missing, id}}, message)
    """
    result, message = {}, ''
    for name in sorted(set(names), key=str.lower):
        plain, _ = plain_name(name)
        if '\\' in plain or plain.rpartition('@')[2].lower() in domains:
            continue
        key = name.lower()
        try:
            group = entra.group_id(plain)
            result[key] = {'name': name, 'id': group, 'members': entra.members(group), 'synced': int(now or time.time())}
        except GroupMissing as exc:
            result[key] = {'name': name, 'members': [], 'error': str(exc), 'missing': True}
        except EntraError as exc:
            # keep the last known members
            result[key] = dict(previous.get(key) or {'name': name, 'members': []}, error=str(exc))
            result[key].pop('missing', None)
            message = str(exc)
    return result, message
