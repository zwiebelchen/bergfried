"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Only one firewall downloads the lists of domains and addresses, the others
    get them from it: the central one gives them to the firewalls it manages,
    the first one of a high availability pair to the second one.

      1. offer   name, checksum and time of every list: "still up to date" costs nothing
      2. answer  the names of the lists that are in use there and different
      3. put     only these, compressed

    Who gets lists waits an hour longer than usual before asking the source
    itself (due() in webfilter_lists.py): after five hours for threats. So
    nobody goes blind when the central firewall is away. Every firewall checks
    what it gets as if it came from the source.
"""
import base64
import hashlib
import ipaddress
import json
import os
import random
import re
import time
import zlib

NAME = re.compile(r'^([a-z0-9]+)/([a-z0-9-]+)$')
DOMAIN = re.compile(r'^([a-z0-9_]([a-z0-9_-]{0,62}\.)+[a-z0-9-]{2,63})$')
LINK = re.compile(r'^(?![0-9.]+/[0-9]{1,2}$)((?:[a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}|\d{1,3}(?:\.\d{1,3}){3})(:\d{1,5})?(/[!-~]*[A-Za-z0-9][!-~]*)$')
MAX_SIZE = 200 << 20
SMALL = 1000


class Shared:
    def __init__(self, state_dir, now=None):
        self.base, self.now = os.path.join(state_dir, 'lists'), now or time.time()

    def file(self, name, kind):
        return os.path.join(self.base, '%s.%s' % (name, kind))

    def meta(self, name):
        try:
            with open(self.file(name, 'json')) as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self, name, meta):
        with open(self.file(name, 'json') + '.tmp', 'w') as handle:
            json.dump(meta, handle)
        os.replace(self.file(name, 'json') + '.tmp', self.file(name, 'json'))

    def names(self):
        result = []
        for prefix in sorted(os.listdir(self.base)) if os.path.isdir(self.base) else []:
            folder = os.path.join(self.base, prefix)
            result += ['%s/%s' % (prefix, x[:-5]) for x in sorted(os.listdir(folder)) if x.endswith('.json') and NAME.match('%s/%s' % (prefix, x[:-5]))] if os.path.isdir(folder) else []
        return result

    # ------------------------------------------------ the one that downloads
    def offer(self):
        """ lists that were downloaded here, never those that came from another firewall """
        result = {}
        for name in self.names():
            meta = self.meta(name)
            if meta.get('digest') and not meta.get('shared') and not meta.get('error') and os.path.isfile(self.file(name, 'txt')):
                result[name] = {'digest': meta['digest'], 'time': meta['last_success'], 'count': meta.get('count', 0)}
        return result

    def pack(self, name):
        with open(self.file(name, 'txt'), 'rb') as handle:
            text = handle.read()
        meta = self.meta(name)
        return {'name': name, 'digest': hashlib.sha256(text).hexdigest(), 'time': meta.get('last_success', 0), 'data': base64.b64encode(zlib.compress(text, 6)).decode()}

    # ------------------------------------------------ the one that gets them
    def answer(self, offered):
        """ :return: names of the lists we want to have """
        wanted = []
        for name, item in (offered or {}).items() if isinstance(offered, dict) else ():
            # only what is in use here, that is: downloaded once
            if not NAME.match(str(name)) or not isinstance(item, dict) or not isinstance(item.get('time'), (int, float)) or not os.path.isfile(self.file(name, 'json')):
                continue
            meta = self.meta(name)
            if item['time'] <= meta.get('last_success', 0):
                continue
            if item.get('digest') == meta.get('digest') and os.path.isfile(self.file(name, 'txt')):
                self.save(name, dict(meta, last_success=min(item['time'], self.now), shared=self.now, error=None, failures=0))
            else:
                wanted.append(name)
        return wanted

    def put(self, item):
        """ :return: '' or what is wrong with this list """
        name = str((item or {}).get('name'))
        if not NAME.match(name) or not os.path.isfile(self.file(name, 'json')):
            return 'not in use here'
        try:
            unpack = zlib.decompressobj()
            text = unpack.decompress(base64.b64decode(item['data'], validate=True), MAX_SIZE)
            if unpack.unconsumed_tail or hashlib.sha256(text).hexdigest() != item['digest']:
                raise ValueError('damaged')
            lines = text.decode('ascii').split()
        except (ValueError, KeyError, TypeError, zlib.error):
            return 'damaged'
        if not lines or not (all(DOMAIN.match(x) for x in lines) or all(self._network(x) for x in lines) or all(LINK.match(x) for x in lines)):
            return 'something else than domains, networks or addresses'
        meta = self.meta(name)
        if meta.get('count', 0) > SMALL and len(lines) < meta['count'] / 2:
            return 'only %d of %d entries are left' % (len(lines), meta['count'])
        with open(self.file(name, 'txt') + '.tmp', 'wb') as handle:
            handle.write(text)
        os.replace(self.file(name, 'txt') + '.tmp', self.file(name, 'txt'))
        self.save(name, dict(meta, digest=item['digest'], count=len(lines), last_success=min(float(item.get('time') or 0), self.now), last_modified=None, shared=self.now, error=None, failures=0))
        return ''

    @staticmethod
    def _network(text):
        try:
            network = ipaddress.ip_network(text)
            # 0.0.0.0/0 is "global", too
            return network.is_global and network.prefixlen >= (8 if network.version == 4 else 16)
        except ValueError:
            return False


def give(shared, ask):
    """
    :param ask: function (command, dict) -> dict, the other firewall
    :return: number of lists that were sent
    """
    offered, sent = shared.offer(), 0
    if not offered:
        return 0
    wanted = [x for x in ask('offer', offered).get('wanted') or [] if x in offered]
    for number, name in enumerate(wanted):
        ask('put', dict(shared.pack(name), last=number == len(wanted) - 1))
        sent += 1
    return sent


def serve(shared, command, data, reload=None):
    """ the other side of give() """
    if command == 'offer':
        return {'wanted': shared.answer(data)}
    if command == 'put':
        problem = shared.put(data)
        if data.get('last') and reload:
            # not all of them at the same moment, they may be virtual machines on one host
            reload(random.randint(0, 90))
        return {'status': 'failed' if problem else 'ok', 'problem': problem}
    return {}
