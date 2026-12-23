#!/usr/bin/env python3
"""
How well does the application catalog (names of servers) recognise applications?

    app-quality.py <sources of nDPI> [--markdown] [--missing]

Two references that have nothing to do with the source of the catalog (v2fly/domain-list-community):
  * recorded traffic: the names of servers in the captures nDPI is tested with, and what nDPI recognised there
  * the list of server names inside nDPI
Compared are only applications both know. "wrong" means that the catalog calls a server a different application.
"""
import argparse
import collections
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, '..', 'security', 'bergfried-appcontrol', 'src', 'opnsense', 'data', 'bergfried')
# name in nDPI, where it differs from the key in the catalog
SAME = {
    'twitter': 'x', 'microsoft365': 'office365', 'msonedrive': 'onedrive', 'msteams': 'teams', 'teams': 'teams', 'teamsteam': 'teams', 'applesiri': 'apple', 'appleicloud': 'icloud',
    'gmail': 'gmail', 'youtubeupload': 'youtube', 'facebookmessenger': 'messenger', 'fbookreelstory': 'facebook', 'whatsappfiles': 'whatsapp', 'whatsappcall': 'whatsapp',
    'amazonvideo': 'primevideo', 'disneyplus': 'disney', 'protonvpn': 'proton', 'googledocs': 'googledrive', 'chatgpt': 'openai', 'openai': 'openai', 'gemini': 'gemini',
    'rockstargames': 'rockstar', 'epicgames': 'epicgames', 'xbox': 'xbox', 'playstation': 'playstation', 'battlenet': 'blizzard', 'blizzard': 'blizzard',
}
# one contains the other: no mistake
RELATED = [{'facebook', 'instagram', 'whatsapp', 'messenger', 'threads', 'meta'}, {'openai', 'aiservices'}, {'gemini', 'aiservices'}, {'claude', 'aiservices'}, {'anthropic', 'aiservices'},
           {'office365', 'onedrive', 'teams', 'sharepoint', 'outlook', 'skype', 'microsoft'}, {'twitch', 'amazon', 'primevideo'}, {'steam', 'steamcontent'}, {'google', 'youtube', 'gmail', 'googledrive', 'googlemeet', 'gemini', 'googleplay'},
           {'apple', 'icloud', 'appletv', 'applemusic', 'facetime'}]


def plain(name):
    return re.sub(r'[^a-z0-9]', '', name.lower())


class Catalog:
    def __init__(self, folder=DATA):
        self.names = json.load(open(os.path.join(folder, 'catalog', 'app.json')))['items']
        self.exact, self.below = collections.defaultdict(set), collections.defaultdict(set)
        for key in self.names:
            for line in open(os.path.join(folder, 'apps', key + '.txt')):
                line = line.strip().lower()
                if line and not line.startswith('#'):
                    (self.below if line.startswith('*.') else self.exact)[line[2:] if line.startswith('*.') else line].add(key)
        self.known = {plain(k): k for k in self.names} | {plain(v): k for k, v in self.names.items()}

    def key(self, ndpi):
        found = SAME.get(plain(ndpi), None)
        return found if found in self.names else self.known.get(plain(ndpi))

    def find(self, host):
        host = host.lower().rstrip('.')
        parts = host.split('.')
        result = set(self.exact.get(host, ()))
        for i in range(len(parts)):
            result |= self.below.get('.'.join(parts[i:]), set())
        return result


def related(a, b):
    return a == b or any(a in x and b in x for x in RELATED)


def judge(catalog, pairs):
    """ pairs (host, name in nDPI) -> {app: Counter(right, wrong, unknown)}, [(host, expected, found)] """
    counts, mistakes = collections.defaultdict(collections.Counter), []
    for host, name in sorted(set(pairs)):
        wanted = catalog.key(name)
        if not wanted:
            continue
        found = catalog.find(host)
        verdict = 'right' if any(related(wanted, x) for x in found) else 'wrong' if found else 'unknown'
        counts[wanted][verdict] += 1
        if verdict != 'right':
            mistakes.append((host, wanted, ','.join(sorted(found))))
    return counts, mistakes


def recorded(ndpi):
    line = re.compile(r'\[proto: [\d./]+/([^\]]+)\].*?\[(?:Hostname/SNI|Host): ([^\]]+)\]')
    for filename in glob.glob(os.path.join(ndpi, 'tests', 'cfgs', 'default', 'result', '*.out')):
        for text in open(filename, errors='replace'):
            m = line.search(text)
            if m and re.fullmatch(r'[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+', m.group(2)) and not re.fullmatch(r'[\d.]+', m.group(2)):
                yield m.group(2).lower(), m.group(1).split('.')[-1]


def listed(ndpi):
    text = open(os.path.join(ndpi, 'src', 'lib', 'ndpi_content_match.c.inc'), errors='replace').read()
    for host, name in re.findall(r'^\s*\{\s*"([^"]+)",\s*"([^"]+)",\s*NDPI_PROTOCOL', text, re.M):
        host = host.strip('.')
        # some entries are only parts of a name
        if re.fullmatch(r'[a-z0-9_-]+(\.[a-z0-9_-]+)+', host):
            yield host, name


def measure(ndpi):
    catalog = Catalog()
    return {name: judge(catalog, source(ndpi)) for name, source in (('recorded traffic', recorded), ('server names of nDPI', listed))}, catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('ndpi')
    parser.add_argument('--missing', action='store_true', help='show every server that was not recognised or wrongly')
    args = parser.parse_args()
    results, catalog = measure(args.ndpi)
    print('| Reference | Applications | Servers | right | unknown | wrong |\n|---|---:|---:|---:|---:|---:|')
    for name, (counts, _) in results.items():
        total = sum(counts.values(), collections.Counter())
        n = sum(total.values()) or 1
        print('| %s | %d | %d | %.1f %% | %.1f %% | %.1f %% |' % (name, len(counts), n, *(100 * total[x] / n for x in ('right', 'unknown', 'wrong'))))
    if args.missing:
        for name, (_, mistakes) in results.items():
            print('\n' + name)
            for host, wanted, found in mistakes:
                print('  %-45s %-14s %s' % (host, wanted, 'as ' + found if found else '-'))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except BrokenPipeError:
        pass
