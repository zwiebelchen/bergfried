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

    Local users of OPNsense as a source of logons, next to the agents on the
    domain controllers: whoever is connected through OpenVPN, IPsec (mobile
    clients) or the captive portal is known with his user name and address,
    as long as the connection exists. Read with the status scripts of
    OPNsense itself, nothing is changed there.

    Groups of local users are the groups under System: Access: Groups.
"""
import json
import os
import subprocess
import xml.etree.ElementTree as ET

SOURCES = ('openvpn', 'ipsec', 'captiveportal')
SCRIPTS = {
    'openvpn': ['/usr/local/opnsense/scripts/openvpn/ovpn_status.py', '--options', 'server'],
    'ipsec': ['/usr/local/opnsense/scripts/ipsec/list_leases.py', '--leases'],
    'captiveportal': ['/usr/local/opnsense/scripts/captiveportal/listClients.py'],
}
CONFIG = os.environ.get('BERGFRIED_CONFIG_XML', '/conf/config.xml')


def _run(command):
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=30).stdout
        return json.loads(out or 'null')
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def parse_openvpn(data):
    """ ovpn_status.py: {server: {id: {client_list: [{common_name, username, virtual_address, ...}]}}} """
    result = []
    for server in ((data or {}).get('server') or {}).values():
        for client in (server or {}).get('client_list') or []:
            # user name with user authentication, else the certificate name (the user name in OPNsense exports)
            user = client.get('username') or ''
            if user in ('', 'UNDEF'):
                user = client.get('common_name') or ''
            for field in ('virtual_address', 'virtual_ipv6_address'):
                if client.get(field):
                    result.append({'user': user, 'address': client[field], 'source': 'openvpn'})
    return result


def parse_ipsec(data):
    """ list_leases.py --leases: {leases: [{address, online, user}]} """
    return [{'user': x.get('user') or '', 'address': x.get('address'), 'source': 'ipsec'}
            for x in (data or {}).get('leases') or [] if x.get('online')]


def parse_captiveportal(data):
    """ listClients.py: [{userName, ipAddress, ipAddresses}] """
    result = []
    for client in data if isinstance(data, list) else []:
        addresses = client.get('ipAddresses') or [client.get('ipAddress')]
        for address in addresses:
            if address:
                result.append({'user': client.get('userName') or '', 'address': address, 'source': 'captiveportal'})
    return result


PARSERS = {'openvpn': parse_openvpn, 'ipsec': parse_ipsec, 'captiveportal': parse_captiveportal}


def collect(run=_run):
    """ :return: [{user, address, source}] of all connected local users """
    result = []
    for source in SOURCES:
        script = SCRIPTS[source][0]
        if run is _run and not os.path.isfile(script):
            continue
        result.extend(PARSERS[source](run(SCRIPTS[source])))
    return result


def groups(config=None):
    """ local groups: {name (lower case): {name, members: [user ...], local: True}} """
    try:
        root = ET.parse(config or CONFIG).getroot()
    except (OSError, ET.ParseError):
        return {}
    system = root.find('system')
    if system is None:
        return {}
    users = {}
    for user in system.findall('user'):
        uid, name = (user.findtext('uid') or '').strip(), (user.findtext('name') or '').strip().lower()
        if uid and name:
            users[uid] = name
    result = {}
    for group in system.findall('group'):
        name = (group.findtext('name') or '').strip()
        if not name:
            continue
        members = set()
        for member in group.findall('member'):
            # one uid per element, or a comma separated list
            for uid in (member.text or '').split(','):
                if uid.strip() in users:
                    members.add(users[uid.strip()])
        result[name.lower()] = {'name': name, 'members': sorted(members), 'local': True}
    return result
