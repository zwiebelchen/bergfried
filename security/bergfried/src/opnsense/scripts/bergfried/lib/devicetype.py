"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    What kind of device is it: camera, printer, television ...? Guessed from what
    the network knows anyway: the name it asks an address with, the maker of its
    network card, the servers it asks for and what it says when it wants an address
    (DHCP, only with os-bergfried-dpi, which sees these packets). Nothing is sent to the device. A
    device can pretend to be something else, so this sorts and does not prove.

    Policies name a kind as "device:*camera", "*" is not possible in real names.
"""
import json
import os
import re
import time

# kind: (words in the host name, makers, servers that only such devices ask for)
KINDS = {
    'camera': (r'(ip-?cam|camera|kamera|doorbell|hikvision|reolink|dahua|^axis-|^nvr|^dvr)',
               r'hikvision|dahua|axis communications|reolink|vivotek|amcrest|foscam|arlo|wyze|^ring|mobotix|hanwha|ezviz|instar',
               ('hik-connect.com', 'hikvision.com', 'ezvizlife.com', 'reolink.com', 'easy4ipcloud.com', 'dahuap2p.com', 'arlo.com', 'wyzecam.com', 'instar.email')),
    'printer': (r'(printer|drucker|^npi[0-9a-f]{6}|^hp[0-9a-f]{6}$|^brn[0-9a-f]{12}|^brw[0-9a-f]{12}|^epson|^kmfp|^km[0-9a-f]{6}$|officejet|laserjet|ecosys)',
                r'brother|seiko epson|kyocera|lexmark|xerox|ricoh|konica|oki electric|zebra tech',
                ('hpeprint.com', 'epsonconnect.com')),
    'tv': (r'(webostv|bravia|apple-?tv|roku|chromecast|fire-?tv|smart-?tv|fernseher|samsung.*tv|^tizen|^lg-?oled)', r'roku|vizio|tcl king',
           ('samsungotn.net', 'samsungcloudsolution.com', 'samsungcloudsolution.net', 'lgtvsdp.com', 'lgsmartad.com', 'lgtvcommon.com', 'hisense-tv.com')),
    'speaker': (r'(sonos|google-?home|nest-(mini|audio)|^echo-|homepod|soundbar)', r'sonos|bose|bang & olufsen|sound united', ('sonos.com', 'bose.io')),
    'smarthome': (r'(^shelly|^tasmota|^esp[-_][0-9a-f]+|^wled|^tuya|philips-?hue|homematic|^tado|roomba|roborock|dreame|thermostat|smartplug|^sonoff)',
                  r'espressif|tuya|shelly|allterco|signify|philips lighting|eq-3|nest labs|tado|netatmo|ecobee|irobot|roborock|dreame|itead|homematic|nuki',
                  ('tuyaeu.com', 'tuyacn.com', 'tuyaus.com', 'meethue.com', 'shelly.cloud', 'tado.com', 'netatmo.net', 'irobotapi.com', 'roborock.com', 'homematic.com', 'nuki.io', 'ewelink.cc')),
    'console': (r'(playstation|^ps[45]|xbox|nintendo|steamdeck)', r'nintendo|sony interactive', ('srv.nintendo.net', 'xboxlive.com', 'ps5.np.playstation.net')),
    'phone': (r'(^snom|yealink|^sip-|gigaset|grandstream|^ip-?phone|^polycom)', r'snom|yealink|gigaset|grandstream|polycom|mitel|aastra|auerswald', ()),
    'nas': (r'(diskstation|synology|qnap|truenas|^nas[-0-9]*$)', r'synology|qnap|buffalo', ('synology.com', 'qnap.com')),
    'industrial': (r'(^plc|^sps[-0-9]|simatic|^hmi)', r'wago|beckhoff|phoenix contact|schneider electric|rockwell|omron|bernecker|kuka|moxa|sick ag|pilz|siemens ag', ()),
    'mobile': (r'(iphone|ipad|android|galaxy|^pixel|redmi|oneplus|huawei|^mi-?[0-9a-z]+$)', r'oneplus|xiaomi communications|guangdong oppo|vivo mobile', ()),
    'computer': (r'(^desktop-|^laptop|macbook|imac|mac-?mini|^win-|notebook|-pc$|^pc-?|workstation|thinkpad)', r'dell|lenovo|micro-star|fujitsu|framework', ()),
}
# everything that nobody updates and that has no business in the rest of the network
GROUPS = {'iot': ('camera', 'tv', 'speaker', 'smarthome')}
NAMES = {'camera': 'Cameras', 'printer': 'Printers', 'tv': 'Televisions', 'speaker': 'Speakers', 'smarthome': 'Smart home', 'console': 'Game consoles', 'phone': 'Desk telephones',
         'nas': 'Network storage', 'industrial': 'Industrial controllers', 'mobile': 'Mobile phones and tablets', 'computer': 'Computers', 'iot': 'IoT: cameras, televisions, speakers, smart home'}
# not a kind, but used like one: the state from Wazuh
HEALTH = {'healthy': 'Computers that are healthy', 'attention': 'Computers that need attention', 'compromised': 'Computers that reported an attack', 'missing': 'Computers whose agent does not answer',
          'unmanaged': 'Computers without an agent'}
# class of the device in DHCP, the first that fits
CLASSES = [(x, re.compile(y, re.I)) for x, y in (
    ('console', r'^MSFT 5\.0 XBOX|^PS[3-6]\b|playstation|nintendo'),
    ('computer', r'^MSFT '),
    ('printer', r'jetdirect|officejet|laserjet|^HP Printer|^EPSON|^Canon|^Brother|^KYOCERA|^Lexmark|^RICOH|^XEROX|^Mfg=(Hewlett|Xerox|Lexmark)'),
    ('phone', r'^yealink|^snom|IP Phone|^Polycom|^Grandstream|avaya|^Gigaset|^Mitel|^Aastra'),
    ('camera', r'^HIKVISION|^dahua|^AXIS|Network Camera|^IP-?Cam'),
    ('nas', r'^synology|^qnap'),
    ('industrial', r'^SIMATIC|^Siemens'))]
COMPILED = {k: (re.compile(v[0], re.I), re.compile(v[1], re.I)) for k, v in KINDS.items()}
SERVERS = {x: k for k, v in KINDS.items() for x in v[2]}


def dhcp_kind(name, params, maker):
    """ :param name: option 60, :param params: option 55 as "1,3,6" """
    for kind, words in CLASSES:
        if name and words.search(name):
            return kind, 'its DHCP class %s' % name[:40]
    # televisions run Android, too, but only telephones and tablets make up an address
    if name.startswith(('android-dhcp', 'HUAWEI:android')) and maker == 'private address':
        return 'mobile', 'its DHCP class %s' % name[:40]
    # macOS asks for name servers of Windows networks, other devices of Apple do not
    if params.startswith('1,121,3,6,15,') and {'119', '252', '95', '44', '46'} <= set(params.split(',')):
        return 'computer', 'its DHCP request, like macOS'
    return '', ''


def dhcp(state_dir):
    """ :return: {MAC address: (class, params)}, bergfried-dpid writes it """
    try:
        with open(os.path.join(state_dir, 'dpi_stats.json')) as handle:
            return {str(x['mac']): (str(x['class']), str(x['params'])) for x in json.load(handle).get('dhcp') or []}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def kind_of(name, maker, servers=(), asks=('', '')):
    """ :return: (kind or '', reason) """
    for kind, (names, _) in COMPILED.items():
        if name and names.search(name):
            return kind, 'its name'
    for server in sorted(servers):
        labels = str(server).lower().rstrip('.').split('.')
        for i in range(len(labels) - 1):
            if '.'.join(labels[i:]) in SERVERS:
                return SERVERS['.'.join(labels[i:])], 'asks for %s' % '.'.join(labels[i:])
    kind, why = dhcp_kind(asks[0], asks[1], maker)
    if kind:
        return kind, why
    for kind, (_, makers) in COMPILED.items():
        if maker and makers.search(maker):
            return kind, 'made by %s' % maker
    return '', ''


def members(kind):
    return GROUPS.get(kind, (kind,))


def asked(hours=24, now=None):
    """ :return: {client: set of servers from the table above}, from the reports of Unbound when they are switched on """
    result = {}
    try:
        from .report import UNBOUND_DB, _connection, _rows
        with _connection(UNBOUND_DB) as db:
            if db.connection is None:
                return result
            sql = ' OR '.join(['lower(domain) = ? OR lower(domain) LIKE ?'] * len(SERVERS))
            params = [y for x in SERVERS for y in (x, '%.' + x)]
            for row in _rows(db.connection, 'SELECT DISTINCT client, lower(domain) AS domain FROM query WHERE time >= ? AND (%s)' % sql, [int((now or time.time()) - hours * 3600)] + params):
                result.setdefault(row['client'], set()).add(str(row['domain']).rstrip('.'))
    except Exception:
        # without the reports the name and the maker have to do
        pass
    return result
