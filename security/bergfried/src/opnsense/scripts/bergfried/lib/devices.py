"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Which devices are in the internal networks? Name, manufacturer and
    addresses per MAC address, from what OPNsense knows already: automatic
    discovery (hostwatch) or the ARP and NDP tables, and the DHCP leases of
    Dnsmasq and Kea. Nothing is sent into the network.

    A device seen for the first time becomes an event. The first run only
    learns what is there.

    With "New devices may use" the addresses of devices without an approval are
    in the pf table bergfried_newdevices, bergfried_firewall() has the rules.
"""
import ipaddress
import json
import os
import re
import subprocess
import time

from . import devicetype

HOSTS = ['/usr/local/opnsense/scripts/interfaces/list_hosts.py', '-v', '-n']
LEASES = (['/usr/local/opnsense/scripts/dnsmasq/get_dnsmasq_leases.py'], ['/usr/local/opnsense/scripts/kea/get_kea_leases.py'])
FORGET = 90 * 86400
LIMIT = 5000
MAC = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')
VIRTUAL = '00:00:5e:00:01:'     # CARP and VRRP


def run(args):
    if args[0].startswith('/usr/local/') and not os.path.isfile(args[0]):
        return ''
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def _records(text, key):
    try:
        found = json.loads(text).get(key)
    except (ValueError, AttributeError):
        return []
    return found if isinstance(found, list) else []


def private_mac(mac):
    """ made up by the device itself, telephones do this in every wireless network """
    return bool(int(mac[:2], 16) & 2)


def _name(text):
    """ host names come from the device: only what a host name may contain """
    name = str(text or '').rstrip('.')[:63]
    return name if re.fullmatch(r'[\w.-]+', name) else ''


def load(state_dir):
    try:
        with open(os.path.join(state_dir, 'devices.json')) as handle:
            data = json.load(handle)
        return data if isinstance(data.get('devices'), dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def by_address(state_dir):
    """ {address: device}, of several devices with an address the last one seen """
    result = {}
    for mac, item in sorted(((load(state_dir) or {}).get('devices') or {}).items(), key=lambda x: x[1]['last']):
        for address in item['addresses']:
            result[address] = dict(item, mac=mac)
    return result


def _epoch(text, default):
    try:
        return time.mktime(time.strptime(text, '%Y-%m-%dT%H:%M:%SZ')) - time.timezone
    except (TypeError, ValueError):
        return default


def refresh(networks, state_dir, runner=run, now=None, asked=devicetype.asked):
    """
    :param networks: [(interface, ip_network)] of the internal side
    :return: devices seen for the first time
    """
    now = now or time.time()
    state = load(state_dir)
    known = (state or {}).get('devices', {})
    own = set(re.findall(r'^\s*ether (\S+)', runner(['/sbin/ifconfig', '-a']), re.M))
    names = {}
    for command in LEASES:
        for lease in _records(runner(command), 'records'):
            mac, name = str(lease.get('hwaddr') or '').lower(), _name(lease.get('hostname'))
            if mac and name:
                names[mac] = name
    seen = {}
    for row in _records(runner(HOSTS), 'rows'):
        mac = str(row[1]).lower()
        if not MAC.match(mac) or mac in own or mac.startswith(VIRTUAL) or int(mac[:2], 16) & 1:
            continue
        try:
            address = ipaddress.ip_address(str(row[2]).split('%')[0])
        except ValueError:
            continue
        fits = [x for x in networks if x[1].version == address.version and address in x[1]]
        last = min(now, _epoch(row[5] if len(row) > 5 else None, now))
        if not fits or now - last > FORGET:
            continue
        item = seen.setdefault(mac, {'addresses': {}, 'maker': str(row[3] if len(row) > 3 and row[3] else '')[:80], 'last': 0})
        item['addresses'][str(address)] = last
        if last >= item['last']:
            item.update(last=last, interface=max(fits, key=lambda x: x[1].prefixlen)[0])
    if state is None and not seen:
        # nothing to learn from yet, otherwise everything would be new the next time
        return []
    new = []
    # the names a day has seen: once an hour is enough
    look = now - (state or {}).get('typed', 0) >= 3600
    servers = asked() if look else {}
    asks = devicetype.dhcp(state_dir)
    for mac, item in seen.items():
        before = known.get(mac)
        # one IPv4 address and the newest of the many temporary ones of IPv6
        recent = [x[0] for x in sorted(item['addresses'].items(), key=lambda x: (':' in x[0], -x[1])) if item['last'] - x[1] < 86400][:8]
        entry = {'name': names.get(mac) or (before or {}).get('name', ''), 'maker': 'private address' if private_mac(mac) else item['maker'],
                 'interface': item['interface'], 'addresses': recent, 'first': before['first'] if before else now, 'last': item['last']}
        kind, why = devicetype.kind_of(entry['name'], entry['maker'], {y for x in recent for y in servers.get(x, ())}, asks.get(mac, ('', '')))
        # what it asked for once says more than its maker, and it does not ask every hour
        if (before or {}).get('why', '').startswith(('asks for', 'its DHCP')) and not why.startswith(('asks for', 'its')):
            kind, why = before['type'], before['why']
        entry.update(type=kind, why=why)
        if before is None:
            new.append(dict(entry, mac=mac))
        known[mac] = entry
    known = {k: v for k, v in known.items() if now - v['last'] < FORGET}
    known = dict(sorted(known.items(), key=lambda x: -x[1]['last'])[:LIMIT])
    path = os.path.join(state_dir, 'devices.json')
    with open(path + '.tmp', 'w') as handle:
        json.dump({'updated': now, 'devices': known, 'typed': now if look else (state or {}).get('typed', 0)}, handle)
    os.replace(path + '.tmp', path)
    return [] if state is None else new


def events(new, settings=None, now=None):
    now = now or time.time()
    settings = settings or {'approval': 'off', 'approval_interfaces': [], 'approved': []}

    def note(device):
        waits = settings['approval'] != 'off' and settings['approved'] and device['mac'] not in settings['approved'] and \
            device['interface'] in settings['approval_interfaces']
        return ', waits for approval' if waits else ''
    return [{'time': now, 'layer': 'device', 'action': 'alert', 'src': x['addresses'][0] if x['addresses'] else None, 'severity': 3,
             'user': None, 'dst': None, 'detail': 'new device %s in %s%s' % (
                 ' '.join(y for y in (x['name'], x['mac'], '(%s)' % x['maker'] if x['maker'] else '') if y), x['interface'], note(x))} for x in new]


TABLE = 'bergfried_newdevices'
PFCTL = '/sbin/pfctl'


def waiting(settings, state_dir):
    """ {address: device} of the devices that need an approval """
    if settings['approval'] == 'off' or not settings['enabled'] or not settings['approved']:
        # without a single approval the administrator would lock himself out
        return {}
    approved = set(settings['approved'])
    return {k: v for k, v in by_address(state_dir).items()
            if v['mac'] not in approved and v['interface'] in settings['approval_interfaces']}


def restrict(settings, state_dir, pfctl=PFCTL):
    """ :return: addresses that are restricted from now on """
    path = os.path.join(state_dir, 'newdevices.txt')
    try:
        with open(path) as handle:
            before = set(handle.read().split())
    except OSError:
        before = set()
    found = set(waiting(settings, state_dir))
    if found != before:
        with open(path + '.tmp', 'w') as handle:
            handle.write(''.join('%s\n' % x for x in sorted(found)))
        os.replace(path + '.tmp', path)
    if pfctl and (found != before or found):
        # always: a reload of the filter may have come between
        subprocess.run([pfctl, '-t', TABLE, '-T', 'replace', '-f', path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        for address in found - before:
            # what is open already would go on
            subprocess.run([pfctl, '-k', address], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return found - before
