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

    Security policies: one policy for a group of clients, one action per
    application, e.g.

      Employees   app:teams=allow          app:dropbox=block
                  app:youtube=limit:5000:all
                  dpi:bittorrent=block     dpi:unknown=inspect

    Every line becomes an ordinary (virtual) policy, so all layers work as
    usual and events carry the name "Employees: Dropbox". The first matching
    line wins. Actions:

      allow          exception from later blocks, for these clients only
      block, reject
      limit:K:all    K kbit/s in each direction, for all clients together
      limit:K:client K kbit/s for each client
      route:GW       over a gateway or gateway group
      inspect        let it pass, write an event

    The pipes of the traffic shaper are created on Apply
    (OPNsense/Bergfried/ShaperPipes.php) and found by their description.
"""
import json
import os
import re
import uuid

ENTRY = re.compile(r'^([a-z0-9_]+:[A-Za-z0-9_.-]+)=(allow|block|reject|inspect|limit:([0-9]{1,9}):(all|client)|'
                   r'route:([A-Za-z0-9_]+))$')
NAMESPACE = uuid.UUID('6f1b8a52-4f0e-4c62-9d0b-0a1b2c3d4e5f')
CATALOG_DIRS = ('/usr/local/opnsense/data/bergfried/catalog', '/var/db/bergfried/catalog')
# applications that also connect without their usual names: protocols of the deep packet inspection to add
PROTOCOLS = {
    'anydesk': ['anydesk'], 'teamviewer': ['teamviewer'], 'nomachine': ['nomachine'], 'telegram': ['telegram', 'telegramvoip'],
    'whatsapp': ['whatsapp', 'whatsappcall', 'whatsappfiles'], 'signal': ['signal', 'signalvoip'],
    'discord': ['discord', 'discordcall'], 'viber': ['viber', 'vibervoip'], 'line': ['line', 'linecall'],
    'teams': ['teams', 'teamscall'], 'zoom': ['zoom'], 'tor': ['tor'], 'nordvpn': ['nordvpn'],
    'protonvpn': ['protonvpn'], 'mullvad': ['mullvad'], 'surfshark': ['surfshark'], 'tailscale': ['tailscale'],
    'steam': ['steam', 'steamdatagramrelay'], 'teamspeak': ['teamspeak'], 'spotify': ['spotify'],
}


def parse_entries(value):
    """ :return: [(selector, action, parameters)] """
    result = []
    for item in (value or '').split(','):
        match = ENTRY.match(item.strip())
        if match:
            action = match.group(2).split(':')[0]
            result.append((match.group(1), action, {
                'kbit': int(match.group(3)) if match.group(3) else 0, 'per_client': match.group(4) == 'client',
                'gateway': match.group(5) or ''}))
    return result


def pipe_name(policy, selector, direction):
    """ description of a pipe, the same as in ShaperPipes.php """
    return 'Bergfried: %s, %s, %s' % (policy, selector, direction)


def catalog_names():
    """ {selector: name}, for events and the dashboard """
    result = {}
    for directory in CATALOG_DIRS:
        try:
            files = sorted(os.listdir(directory))
        except OSError:
            continue
        for filename in files:
            if not filename.endswith('.json'):
                continue
            try:
                with open(os.path.join(directory, filename)) as handle:
                    data = json.load(handle)
                result.update({'%s:%s' % (data['prefix'], k): v for k, v in data['items'].items()})
            except (OSError, ValueError, KeyError, AttributeError):
                continue
    return result


def expand(policies, objects=None, pipes=None, dpi=False, names=None):
    """
    :param policies: normalised security policies (lib.config)
    :param objects: custom objects by uuid, for their names
    :param pipes: {description: uuid} of the traffic shaper
    :param dpi: deep packet inspection is on
    :return: virtual policies in the format of the policy list
    """
    result = []
    names = catalog_names() if names is None else names
    for policy in policies:
        for index, (selector, action, params) in enumerate(parse_entries(policy['entries'])):
            prefix, key = selector.split(':', 1)
            title = names.get(selector) or ((objects or {}).get(key) or {}).get('name') or key
            title = re.sub(r' \([^)]*\)$', '', title) if prefix == 'dpi' else title
            selectors = [selector]
            if prefix == 'app' and dpi:
                selectors += ['dpi:%s' % x for x in PROTOCOLS.get(key, [])]
            item = {
                'uuid': str(uuid.uuid5(NAMESPACE, '%s|%s' % (policy['uuid'], selector))),
                'enabled': policy['enabled'],
                'sequence': policy['sequence'],
                'order': policy['sequence'] + (index + 1) / 10000.0,
                'action': action if action in ('block', 'reject') else 'pass',
                'traffic': 'outbound',
                'interfaces': list(policy['interfaces']),
                'ipprotocol': 'inet46',
                'network': policy['network'],
                'selectors': selectors,
                'log': policy['log'] if action != 'inspect' else True,
                'description': '%s: %s' % (policy['name'], title),
                'origin': 'security',
                'schedule': policy['schedule'],
                'users': list(policy['users']),
                'gateway': params['gateway'],
                'shaper_up': '',
                'shaper_down': '',
                # allow only counts for the clients of this policy
                'scoped': True,
                'inspect': action == 'inspect',
                'quiet': action == 'allow',
                'parent': policy['uuid'],
                'entry': '%s=%s' % (selector, action),
            }
            if action == 'limit':
                for field, direction in (('shaper_up', 'upload'), ('shaper_down', 'download')):
                    item[field] = (pipes or {}).get(pipe_name(policy['name'], selector, direction), '')
                if not item['shaper_up'] or not item['shaper_down']:
                    item['_notes'] = ['pipe of the traffic shaper missing, bandwidth not limited: press Apply']
            result.append(item)
    return result
