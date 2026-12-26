"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Servers that are not decrypted for single users and devices only, for
    example www.google.com for one telephone, while everybody else is still
    inspected there.

    Squid can not do it: the rules of the web proxy plugin know only one list
    of servers for everybody, and what comes later is never asked. So such a
    connection does not go to the web proxy in the first place. pf decides
    with the first packet and knows only addresses:

      who      where the user is logged on, all addresses of the device
      server   what the DNS of this firewall has answered for this name
               (lib/learn.py) and answers now, and where a program has just refused our
               certificate: its next try passes

    Limit: big services use the same address for several names, and these are
    not decrypted for this device either.

    Every pair "who" has two tables, filled once a minute without a reload:
      bergfried_tls_w<hash>   addresses of who
      bergfried_tls_s<hash>   addresses of the servers
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import time

from lib.learn import match, parse_cache

PFCTL = '/sbin/pfctl'
RULES, LEARNED = 'tls_exceptions.json', 'tls_exceptions_learned.json'
KEEP = 3 * 86400
MAX_ADDRESSES = 2000
ENTRY = re.compile(r'^([a-z0-9][a-z0-9.-]*\.[a-z0-9-]+)=((?:user|group|device):[^,=\r\n]{1,120}|[0-9a-fA-F.:/]+)$')


def parse(text):
    """ "www.google.com=user:lars,..." -> {who: set of names} """
    result = {}
    for item in (text or '').split(','):
        found = ENTRY.match(item.strip())
        if found is None:
            continue
        host, who = found.group(1), found.group(2)
        if ':' not in who or not who.startswith(('user:', 'group:', 'device:')):
            try:
                who = str(ipaddress.ip_network(who, strict=False))
            except ValueError:
                continue
        result.setdefault(who, set()).add(host)
    return result


def _read(filename):
    try:
        with open(filename) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(filename, text):
    with open(filename + '.tmp', 'w') as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(filename + '.tmp', filename)


def resolve(names):
    """ :return: {name: addresses}, asked with the DNS of this firewall """
    result = {}
    for name in names:
        try:
            result[name] = {x[4][0] for x in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}
        except OSError:
            # the domain itself often has no address, only its names have
            continue
    return result


class Exceptions:
    def __init__(self, wanted, state_dir, lookup=None, pfctl=PFCTL, now=None):
        """ :param lookup: function entries -> (addresses, notes), make_lookup() of the compiler """
        self.wanted, self.dir, self.lookup, self.pfctl, self.now = wanted, state_dir, lookup, pfctl, now or time.time()

    @staticmethod
    def tables(who):
        name = hashlib.sha256(who.encode()).hexdigest()[:12]
        return 'bergfried_tls_w' + name, 'bergfried_tls_s' + name

    def file(self, table):
        return os.path.join(self.dir, table + '.txt')

    def prepare(self):
        """ files for the firewall plugin  :return: do the rules change? """
        rules = [dict(zip(('who', 'server'), self.tables(x))) for x in sorted(self.wanted)]
        filename = os.path.join(self.dir, RULES)
        for table in (y for x in rules for y in x.values()):
            if not os.path.exists(self.file(table)):
                _write(self.file(table), '')
        known = {self.file(y) for x in rules for y in x.values()}
        for name in os.listdir(self.dir):
            path = os.path.join(self.dir, name)
            if re.fullmatch(r'bergfried_tls_[ws][0-9a-f]{12}\.txt', name) and path not in known:
                os.unlink(path)
        if _read(filename).get('rules', []) == rules:
            return False
        _write(filename, json.dumps({'rules': rules}))
        return True

    def people(self, who):
        if not who.startswith(('user:', 'group:', 'device:')):
            return {who}
        return set(self.lookup([who])[0]) if self.lookup else set()

    def update(self, cache, refused=(), resolved=None):
        """
        :param cache: lines of the DNS cache
        :param refused: [(address of the client, name, address of the server)], programs that did not accept the certificate
        :param resolved: {name: addresses}, resolve()
        """
        learned, records = _read(os.path.join(self.dir, LEARNED)), parse_cache(cache)
        result = {}
        for who, hosts in self.wanted.items():
            people = self.people(who)
            table_who, table_server = self.tables(who)
            mine = {x: seen for x, seen in (learned.get(who) or {}).items() if self.now - seen < KEEP}
            names = {'*.' + x for x in hosts}
            mine.update(dict.fromkeys(match(names, *records), int(self.now)))
            for address in {y for x in hosts for y in (resolved or {}).get(x, ())}:
                if ipaddress.ip_address(address).is_global:
                    mine[address] = int(self.now)
            networks = [ipaddress.ip_network(x, strict=False) for x in people]
            for client, name, server in refused:
                if not any(name == x or name.endswith('.' + x) for x in hosts):
                    continue
                try:
                    client, address = ipaddress.ip_address(client), ipaddress.ip_address(server)
                except ValueError:
                    continue
                if address.is_global and any(client.version == x.version and client in x for x in networks):
                    mine[str(address)] = int(self.now)
            mine = dict(sorted(mine.items(), key=lambda x: -x[1])[:MAX_ADDRESSES])
            result[who] = mine
            self.fill(table_who, people)
            self.fill(table_server, mine)
        if result != learned:
            _write(os.path.join(self.dir, LEARNED), json.dumps(result))

    def fill(self, table, addresses):
        text = ''.join('%s\n' % x for x in sorted(addresses))
        _write(self.file(table), text)
        # always: a reload of the filter reads the file, but may have come between
        subprocess.run([self.pfctl, '-q', '-t', table, '-T', 'replace', '-f', self.file(table)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
