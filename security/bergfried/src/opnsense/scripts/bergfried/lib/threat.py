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

    Threat protection (Bergfried tab "Threat protection"): two virtual
    policies, like the matching FortiGate features (IP reputation, botnet
    C&C blocking), from the threat: lists of os-bergfried-webfilter:

      bergfried-threat-in   block traffic from known attackers on the WAN
                            interfaces (Spamhaus DROP, compromised hosts, C2)
      bergfried-threat-out  block clients from reaching botnet servers,
                            criminal networks and malware domains, and single
                            malicious addresses under large services

    With os-bergfried-misp the indicators of the own MISP server join both.

    Hits of the outbound policy mean an infected client: the quarantine
    (lib/quarantine.py) can isolate it.
"""

UUID_IN = 'bergfried-threat-in'
UUID_OUT = 'bergfried-threat-out'
INBOUND_LISTS = ('drop', 'compromised', 'c2')
OUTBOUND_LISTS = ('c2', 'drop', 'malware-ip', 'malware', 'malware-medium', 'hosted', 'malware-links', 'phishing-links')


def _policy(uuid, sequence, traffic, interfaces, selectors, description):
    return {
        'uuid': uuid,
        'enabled': True,
        'sequence': sequence,
        'action': 'block',
        'traffic': traffic,
        'interfaces': list(interfaces),
        'ipprotocol': 'inet46',
        'network': 'any',
        'selectors': selectors,
        'log': True,
        'description': description,
        'origin': 'threat',
        'schedule': '',
        'users': [],
    }


def virtual_policies(threat, misp=False):
    """ :param misp: a MISP server is set up (os-bergfried-misp) """
    result = []
    if not threat['enabled']:
        return result
    # the medium list is a part of the full one
    lists = [x for x in threat['lists'] if x != 'malware-medium' or 'malware' not in threat['lists']]
    inbound = ['threat:%s' % x for x in INBOUND_LISTS if x in lists]
    outbound = ['threat:%s' % x for x in OUTBOUND_LISTS if x in lists]
    if misp:
        inbound.append('misp:ip')
        outbound.append('misp:all')
    if threat['inbound_interfaces'] and inbound:
        result.append(_policy(UUID_IN, 2, 'inbound', threat['inbound_interfaces'], inbound,
                              'Threat protection: known attackers'))
    if threat['outbound_interfaces'] and outbound:
        result.append(_policy(UUID_OUT, 3, 'outbound', threat['outbound_interfaces'], outbound,
                              'Threat protection: botnet and malware'))
    return result
