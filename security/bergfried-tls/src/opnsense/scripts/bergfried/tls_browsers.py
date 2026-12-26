#!/usr/local/bin/python3
"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    "Decrypt only browsers": a helper that Squid asks for every connection it
    could decrypt. On Android nearly all apps refuse a CA that the user has
    installed, only the browsers accept it. Which program opens a connection
    is not visible, but the first message of TLS shows how it was built:

      Chrome and other browsers with its engine offer "trust anchors" (0xca34),
      the browser window inside of apps (WebView) and the network library of
      the Google apps (Cronet) do not, although all of them have the same engine
      Firefox alone sends "delegated credentials" together with a record limit

    Seen in the traffic of a telephone with Android in December 2026, the
    fingerprints are in tests/test_tls.py. What is not recognised passes
    without decryption: nothing breaks, but it is not inspected either.

    Squid sends "channel client handshake", the answer is "channel OK" for
    connections to decrypt and "channel ERR" for those that pass.
"""
import base64
import binascii
import ipaddress
import json
import os
import sys
import threading
import time

CLIENTS = os.environ.get('BERGFRIED_TLS_BROWSERS', '/usr/local/etc/squid/bergfried_browsers.acl')
COUNTS = os.environ.get('BERGFRIED_TLS_BROWSERS_SEEN', '/var/log/squid/bergfried_browsers.json')
TRUST_ANCHORS, DELEGATED, RECORD_LIMIT = 0xca34, 0x0022, 0x001c


def extensions(data):
    """ :return: numbers of the extensions in the first message of a client, None when it is something else """
    message, position = b'', 0
    # the message may be split into several records
    while position + 5 <= len(data) and data[position] == 22:
        size = int.from_bytes(data[position + 3:position + 5], 'big')
        message += data[position + 5:position + 5 + size]
        position += 5 + size
    if len(message) < 43 or message[0] != 1:
        return None
    message = message[4:4 + int.from_bytes(message[1:4], 'big')]
    try:
        position = 34
        position += 1 + message[position]
        position += 2 + int.from_bytes(message[position:position + 2], 'big')
        position += 1 + message[position]
    except IndexError:
        return None
    end = position + 2 + int.from_bytes(message[position:position + 2], 'big')
    position += 2
    found = set()
    while position + 4 <= min(end, len(message)):
        found.add(int.from_bytes(message[position:position + 2], 'big'))
        position += 4 + int.from_bytes(message[position + 2:position + 4], 'big')
    return found


def is_browser(data):
    found = extensions(data)
    if found is None:
        return False
    return TRUST_ANCHORS in found or {DELEGATED, RECORD_LIMIT} <= found


class Helper:
    def __init__(self, clients=CLIENTS, counts=COUNTS):
        self.clients, self.counts = clients, counts
        self.stamp, self.networks, self.known = None, [], {}
        self.seen, self.saved, self.dirty, self.lock = {}, 0, False, threading.Lock()

    def chosen(self, address):
        """ is this one of the clients where only browsers are decrypted? The file changes when somebody logs on """
        try:
            info = os.stat(self.clients)
            stamp = info.st_mtime_ns, info.st_ino
        except OSError:
            stamp = None
        if stamp != self.stamp:
            self.stamp, self.networks, self.known = stamp, [], {}
            try:
                with open(self.clients) as handle:
                    self.networks = [ipaddress.ip_network(x.strip(), strict=False) for x in handle if x.strip()]
            except (OSError, ValueError):
                # not readable yet: look again with the next connection
                self.networks, self.stamp = [], None
        if address not in self.known:
            if len(self.known) > 10000:
                self.known = {}
            try:
                item = ipaddress.ip_address(address)
                self.known[address] = any(x.version == item.version and item in x for x in self.networks)
            except ValueError:
                self.known[address] = False
        return self.known[address]

    def decrypt(self, client, handshake):
        if not self.chosen(client):
            return True
        try:
            browser = is_browser(base64.b64decode(handshake, validate=True))
        except (ValueError, binascii.Error):
            browser = False
        self.count(client, browser)
        return browser

    def count(self, client, browser, now=None):
        """ for the page: a new version of a browser that is not recognised any more has to be noticed """
        now = now or time.time()
        day = int(now // 86400)
        with self.lock:
            item = self.seen.setdefault(day, {}).setdefault(client, [0, 0])
            item[0 if browser else 1] += 1
            self.dirty = True
        if now - self.saved >= 20:
            self.save(now)

    def save(self, now=None):
        now = now or time.time()
        with self.lock:
            if not self.dirty:
                return
            self.saved, self.dirty = now, False
            self.seen = {k: v for k, v in self.seen.items() if k >= now // 86400 - 1}
            text = json.dumps(self.seen)
        try:
            with open(self.counts + '.tmp', 'w') as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(self.counts + '.tmp', self.counts)
        except OSError:
            pass


def main():
    helper = Helper()
    try:
        with open(helper.counts) as handle:
            helper.seen = {int(k): v for k, v in json.load(handle).items()}
    except (OSError, ValueError, AttributeError):
        helper.seen = {}

    def regularly():
        # the last ones before a pause, too
        while True:
            time.sleep(20)
            helper.save()
    threading.Thread(target=regularly, daemon=True).start()
    for line in sys.stdin:
        parts = line.split()
        if len(parts) < 2:
            continue
        good = helper.decrypt(parts[1], parts[2] if len(parts) > 2 else '')
        print('%s %s' % (parts[0], 'OK' if good else 'ERR'), flush=True)


if __name__ == '__main__':
    main()
