"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    One event log for all firewalls: the central firewall fetches the new events of
    the others every minute over their API, with the key of the central management,
    and keeps them together with its own in central_events.db.

    A firewall that was not reachable is asked for everything it still has when it
    is back, nothing is lost as long as its own log goes back far enough.
"""
import concurrent.futures
import os
import sqlite3
import time

from .central import RemoteError
from .events import EventStore, FIELDS

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, firewall TEXT NOT NULL, %s);
CREATE INDEX IF NOT EXISTS central_time ON events (time);
CREATE INDEX IF NOT EXISTS central_firewall ON events (firewall, time);
CREATE TABLE IF NOT EXISTS firewalls (uuid TEXT PRIMARY KEY, name TEXT, last INTEGER, asked REAL, problem TEXT);
""" % ', '.join(FIELDS)
OWN = 'own'
# so many answers with 5000 events each in one run, the rest follows a minute later
ROUNDS = 20


class CentralLog:
    def __init__(self, state_dir):
        self.db = sqlite3.connect(os.path.join(state_dir, 'central_events.db'), timeout=30)
        os.chmod(os.path.join(state_dir, 'central_events.db'), 0o640)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def last(self, uuid):
        row = self.db.execute('SELECT last FROM firewalls WHERE uuid = ?', (uuid,)).fetchone()
        return row[0] if row else 0

    def add(self, uuid, name, answer, now):
        """ :return: True when there is more """
        rows, fields, last = answer.get('rows'), answer.get('fields'), answer.get('last')
        if not isinstance(rows, list) or not isinstance(fields, list) or not isinstance(last, int):
            raise RemoteError('no event log there, install the same version')
        before = self.last(uuid)
        # what we do not know is left out, what is missing stays empty
        place = [fields.index(x) if x in fields else None for x in FIELDS]
        clean = lambda x: x if x is None or isinstance(x, (int, float)) else str(x)[:2000]  # noqa: E731
        self.db.executemany('INSERT INTO events (firewall, %s) VALUES (?%s)' % (', '.join(FIELDS), ', ?' * len(FIELDS)),
                            [[name] + [clean(x[i]) if i is not None else None for i in place] for x in rows if isinstance(x, list) and len(x) == len(fields)])
        # a new installation counts from the beginning again
        number = max((x[0] for x in rows), default=0 if last < before else before)
        self.db.execute('INSERT OR REPLACE INTO firewalls VALUES (?, ?, ?, ?, ?)', (uuid, name, number, now, ''))
        self.db.commit()
        return number < last

    def failed(self, uuid, name, problem, now):
        self.db.execute('INSERT OR REPLACE INTO firewalls VALUES (?, ?, ?, ?, ?)', (uuid, name, self.last(uuid), now, problem))
        self.db.commit()

    def fetch(self, central, own, days, now=None):
        """ :param own: path of the event log of this firewall """
        now = now or time.time()
        store = EventStore(own)
        try:
            for _ in range(ROUNDS):
                if not self.add(OWN, central.hostname, store.after(self.last(OWN)), now):
                    break
        finally:
            store.close()

        def one(firewall, after):
            answers, problem = [], ''
            try:
                for _ in range(ROUNDS):
                    answer = firewall.ask('events', timeout=30, after=after)
                    answers.append(answer)
                    rows = answer.get('rows') or []
                    if not rows or rows[-1][0] >= answer.get('last', 0):
                        break
                    after = rows[-1][0]
            except (RemoteError, TypeError, IndexError) as exc:
                problem = str(exc)
            return firewall, answers, problem
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            jobs = [pool.submit(one, x, self.last(x.uuid)) for x in central.firewalls]
        for job in jobs:
            firewall, answers, problem = job.result()
            try:
                for answer in answers:
                    self.add(firewall.uuid, firewall.name, answer, now)
            except RemoteError as exc:
                problem = str(exc)
            if problem:
                self.failed(firewall.uuid, firewall.name, problem, now)
        # those that are not managed any more: their events stay until they are too old
        known = [OWN] + [x.uuid for x in central.firewalls]
        self.db.execute('DELETE FROM firewalls WHERE uuid NOT IN (%s)' % ','.join('?' * len(known)), known)
        self.db.execute('DELETE FROM events WHERE time < ?', (now - days * 86400,))
        self.db.commit()

    def status(self):
        return [dict(zip(('uuid', 'name', 'last', 'asked', 'problem'), x)) for x in self.db.execute('SELECT uuid, name, last, asked, problem FROM firewalls ORDER BY uuid != ?, name', (OWN,))]


def wanted(root):
    node = root.find('./OPNsense/BergfriedCentral')
    return node is not None and node.findtext('events') == '1'


def remove(state_dir):
    for end in ('', '-wal', '-shm'):
        try:
            os.unlink(os.path.join(state_dir, 'central_events.db' + end))
        except OSError:
            pass
