"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    802.1X: who logs on at a switch or an access point. It asks the RADIUS server of
    this firewall (os-freeradius).

    Two sources, both written by FreeRADIUS below /var/log/radacct:

      bergfried/logon-<day>   every successful logon with the name that was really
                              checked. The files of data/bergfried/identity/radius
                              make FreeRADIUS write it, see install()
      <switch>/detail-<day>   accounting: the switch tells when a connection ends and
                              often the address of the device

    The name in the accounting is never used: with PEAP and TTLS a device can write
    there whatever it likes. The addresses mostly come from the devices that Bergfried
    knows (lib/devices.py), because a switch often only tells the hardware address.
"""
import json
import os
import re
import subprocess
import time

FOLDER = os.environ.get('BERGFRIED_RADACCT', '/var/log/radacct')
DEVICES = os.environ.get('BERGFRIED_DEVICES', '/var/db/bergfried/devices.json')
# a switch reports a connection again and again (interim updates); silent for so long means gone
SILENT = 86400
MAX_READ = 8 << 20
KEEP = 7 * 86400
RADDB = os.environ.get('BERGFRIED_RADDB', '/usr/local/etc/raddb')
PARTS = {'policy': 'policy.d/bergfried', 'module': 'mods-enabled/bergfried'}
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../../data/bergfried/identity/radius')
CHECK = ['/usr/local/sbin/radiusd', '-C', '-lstdout']
RESTART = ['/usr/local/sbin/configctl', 'freeradius', 'restart']
# the password belongs to the name itself, there is no tunnel
DIRECT = ('', 'MD5', 'PWD', 'GTC', 'MSCHAPv2', 'MS-EAP-Authentication')
LINE = re.compile(r'^\s+([A-Za-z0-9-]+) = (.*)$')


def _mac(text):
    plain = re.sub(r'[^0-9a-f]', '', str(text or '').lower())
    return ':'.join(plain[i:i + 2] for i in range(0, 12, 2)) if len(plain) == 12 else None


def records(text):
    """ one dict per packet: a line with the time, then indented lines "name = value" """
    current = {}
    for line in text.splitlines():
        match = LINE.match(line)
        if match:
            value = match.group(2).strip()
            current[match.group(1)] = value[1:-1].replace('\\\\', '\\') if len(value) > 1 and value[0] == value[-1] == '"' else value
        elif current:
            yield current
            current = {}
    if current:
        yield current


def _read(filename):
    try:
        with open(filename, 'rb') as handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - MAX_READ))
            return handle.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def _days(now):
    """ yesterday and today """
    return [time.strftime('%Y%m%d', time.localtime(now - x)) for x in (86400, 0)]


def checked_name(kind, inner, outer, upn, common_name):
    """ the name that the password or the certificate belongs to, '' when nobody checked it """
    if kind == 'TLS':
        return upn or common_name
    return inner or (outer if kind in DIRECT else '')


def logons(folder, now):
    """ :return: {(switch, mac): (user, time)}, the last logon of each device """
    found = {}
    for day in _days(now):
        for line in _read(os.path.join(folder, 'bergfried', 'logon-%s' % day)).splitlines():
            part = line.split('\t')
            mac = _mac(part[2]) if len(part) == 8 else None
            if mac and part[0].isdigit():
                # also without a name: then nobody is logged on there any more
                found[part[1], mac] = checked_name(*(x.replace('\\\\', '\\') for x in part[3:])), int(part[0])
    return found


def accounting(folder, now):
    """ :return: {(switch, mac): {'time', 'open', 'addresses'}}, set of the switches that send accounting """
    try:
        switches = sorted(x for x in os.listdir(folder) if x != 'bergfried')
    except OSError:
        return {}, set()
    found, reporting = {}, set()
    for day in _days(now):
        for switch in switches:
            for x in records(_read(os.path.join(folder, switch, 'detail-%s' % day))):
                state, stamp = x.get('Acct-Status-Type', ''), x.get('Timestamp', '')
                if not stamp.isdigit():
                    continue
                reporting.add(switch)
                if state in ('Accounting-On', 'Accounting-Off'):
                    # the switch was started again: every device has to log on again
                    for key, device in found.items():
                        if key[0] == switch:
                            device.update(open=set(), time=int(stamp))
                    continue
                mac = _mac(x.get('Calling-Station-Id'))
                if not mac:
                    continue
                device = found.setdefault((switch, mac), {'open': set(), 'addresses': [], 'time': 0})
                device['time'] = int(stamp)
                addresses = [x[y].split('/')[0] for y in ('Framed-IP-Address', 'Framed-IPv6-Address') if x.get(y)]
                if state == 'Stop':
                    device['open'].discard(x.get('Acct-Session-Id'))
                elif state in ('Start', 'Interim-Update', 'Alive'):
                    device['open'].add(x.get('Acct-Session-Id'))
                    device['addresses'] = addresses or device['addresses']
    return found, reporting


def sessions(folder=None, now=None, timeout=480):
    """ :return: [(user, mac, [addresses])] of the devices that are logged on, the oldest logon first """
    now, folder = now or time.time(), folder or FOLDER
    devices, reporting = accounting(folder, now)
    last = {}
    for (switch, mac), (user, stamp) in logons(folder, now).items():
        if mac not in last or stamp >= last[mac][2]:
            last[mac] = user, switch, stamp
    result = []
    for mac, (user, switch, stamp) in last.items():
        device = devices.get((switch, mac))
        if device and device['open']:
            valid = now - max(device['time'], stamp) < SILENT
        elif device and device['time'] >= stamp:
            valid = False
        else:
            # no word from the switch: just logged on, or it sends no accounting at all
            valid = now - stamp < (300 if switch in reporting else timeout * 60)
        if valid:
            result.append((stamp, user, mac, device['addresses'] if device else []))
    return [x[1:] for x in sorted(result)]


def person(user):
    """ computers log on, too, and devices without 802.1X with their hardware address: these are no users """
    return bool(user) and not user.lower().startswith('host/') and not user.endswith('$') and _mac(user) is None


def collect(folder=None, devices=None, now=None, timeout=480):
    """ :return: [{user, address, source}] """
    try:
        with open(devices or DEVICES) as handle:
            known = json.load(handle).get('devices') or {}
    except (OSError, ValueError, AttributeError):
        known = {}
    result = {}
    for user, mac, addresses in sessions(folder, now, timeout):
        if person(user):
            for address in addresses or (known.get(mac) or {}).get('addresses') or []:
                # the newest connection wins
                result[address] = {'user': user, 'address': address, 'source': 'radius'}
    return list(result.values())


def cleanup(folder=None, now=None):
    folder = os.path.join(folder or FOLDER, 'bergfried')
    try:
        for name in os.listdir(folder):
            filename = os.path.join(folder, name)
            if name.startswith('logon-') and os.path.getmtime(filename) < (now or time.time()) - KEEP:
                os.unlink(filename)
    except OSError:
        pass


def install(enabled, raddb=None, run=subprocess.run):
    """
    put our two files next to those of os-freeradius, or take them away. FreeRADIUS
    checks them first: a mistake must never stop the logons of a whole company
    :return: None (nothing to do), 'installed', 'removed' or a message what is wrong
    """
    raddb = raddb or RADDB
    if not os.path.isfile(os.path.join(raddb, 'radiusd.conf')):
        return 'os-freeradius is not installed or not enabled' if enabled else None
    before, after = {}, {}
    for part, name in PARTS.items():
        filename = os.path.join(raddb, name)
        try:
            with open(filename) as handle:
                before[filename] = handle.read()
        except (OSError, ValueError):
            before[filename] = None
        after[filename] = None
        if enabled:
            with open(os.path.join(SOURCE, part)) as handle:
                after[filename] = handle.read()
    if before == after:
        return None

    def put(contents):
        for filename, text in contents.items():
            if text is None:
                if os.path.exists(filename):
                    os.unlink(filename)
            else:
                with open(filename, 'w') as handle:
                    handle.write(text)
                os.chmod(filename, 0o644)
    try:
        put(after)
        check = run(CHECK, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        put(before)
        return 'FreeRADIUS: %s' % exc
    if check.returncode != 0:
        put(before)
        lines = [x for x in (check.stdout + check.stderr).splitlines() if x.strip()]
        return 'FreeRADIUS does not accept the files of Bergfried: %s' % ' '.join(lines[-2:])
    run(RESTART, capture_output=True, text=True, timeout=120)
    return 'installed' if enabled else 'removed'
