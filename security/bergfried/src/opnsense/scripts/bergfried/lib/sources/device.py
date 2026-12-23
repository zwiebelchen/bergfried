"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Source "device" for Bergfried policies: device:<name> as known from DHCP,
    device:00-1b-a9-11-22-33 or device:*camera for all of one kind (devicetype.py). The policy follows the device to its addresses,
    see lib/devices.py. Both can be forged by somebody who tries, so this sorts
    devices, it does not prove who they are.
"""
import json
import os
import re

from ..devices import by_address
from ..devicetype import HEALTH, NAMES, members


def normal(text):
    """ MAC address without separators, None when it is a name """
    plain = re.sub(r'[-.:]', '', text.lower())
    return plain if re.fullmatch(r'[0-9a-f]{12}', plain) else None


class Source:
    prefixes = ('device',)

    def __init__(self, state_dir):
        # an address belongs to the device that was seen with it last
        self.known = by_address(state_dir)
        # state of the computers from Wazuh, endpoint.py of os-bergfried-identity
        try:
            with open(os.path.join(state_dir, 'endpoint.json')) as handle:
                self.states = json.load(handle).get('states')
        except (OSError, ValueError, AttributeError):
            self.states = None

    def health(self, state):
        if state == 'unmanaged':
            # computers in the network that have no agent
            return {a for a, x in self.known.items() if x.get('type') == 'computer' and not any(y in self.states for y in x['addresses'])}
        found = {a for a, x in self.states.items() if x == state}
        # all addresses of the same device, Wazuh only knows one
        return found | {y for a in found for y in (self.known.get(a) or {}).get('addresses', [])}

    def resolve(self, entries):
        addresses, notes = set(), []
        for entry in entries:
            wanted = entry.split(':', 1)[1].strip()
            if wanted.startswith('*'):
                kind = wanted[1:].lower()
                if kind in HEALTH:
                    if self.states is None:
                        notes.append('the state of the computers is not known, set up Wazuh on the page Endpoint health')
                    else:
                        addresses.update(self.health(kind))
                    continue
                if kind not in NAMES:
                    notes.append('there is no kind of device called "%s"' % wanted)
                addresses.update(a for a, x in self.known.items() if x.get('type') and x['type'] in members(kind))
                continue
            mac, name = normal(wanted), wanted.lower().rstrip('.')
            found = {a: x['mac'] for a, x in self.known.items()
                     if (x['mac'].replace(':', '') == mac if mac else name in (x['name'].lower(), x['name'].lower().split('.')[0]))}
            if not found:
                notes.append('device "%s" is not in the network' % wanted)
            elif not mac and len(set(found.values())) > 1:
                notes.append('%d devices are called "%s"' % (len(set(found.values())), wanted))
            addresses.update(found)
        return addresses, notes
