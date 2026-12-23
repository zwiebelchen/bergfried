#!/usr/bin/env python3
"""
How much of today's malware and phishing do the free sources of Bergfried know?

    python3 tools/detection-rate.py

Loads no malware, only lists: what was reported as malicious during the last
days, and what the sources of Bergfried say about it. To be fair to daily life
the lists of Bergfried are taken as they were a day ago: that is what a
firewall has that loads them once a day.

Not independent of each other: the domain list collects from many of the
services that are asked here. The number says how fast and how complete it is,
not how it does with something nobody has reported yet.
"""
import csv
import datetime
import io
import ipaddress
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '../security/bergfried-yara/src/opnsense/scripts/bergfried'))
import hashes  # noqa: E402

RAW = 'https://raw.githubusercontent.com/%s/%s/%s'
FEEDS = {
    'malware addresses (URLhaus)': ['https://urlhaus.abuse.ch/downloads/csv_recent/'],
    'phishing (OpenPhish)': [RAW % ('openphish/public_feed', 'refs/heads/main', 'feed.txt'), 'https://openphish.com/feed.txt'],
    'control servers and malware (ThreatFox)': ['https://threatfox.abuse.ch/export/csv/domains/recent/', 'https://threatfox.abuse.ch/export/csv/urls/recent/'],
}
SAMPLES = ['https://bazaar.abuse.ch/export/csv/recent/']
TOP = ['https://tranco-list.eu/top-1m.csv.zip']


def load(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'bergfried-detection-rate'})
    with urllib.request.urlopen(request, timeout=120) as answer:
        data = answer.read(200 << 20)
    if data[:2] == b'PK':
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            data = archive.read(archive.namelist()[0])
    return data.decode('utf-8', 'replace')


def first(urls):
    for url in urls:
        try:
            text = load(url)
            if text.strip():
                return text
        except Exception as exc:
            print('  not available: %s (%s)' % (url, exc), flush=True)
    return ''


def before(repository, path, hours):
    """ the file as it was so many hours ago """
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ')
    headers = {'User-Agent': 'bergfried-detection-rate'}
    if os.environ.get('GITHUB_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
    url = 'https://api.github.com/repos/%s/commits?per_page=1&until=%s&path=%s' % (repository, since, urllib.parse.quote(path))
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as answer:
        [commit] = json.load(answer)
    return load(RAW % (repository, commit['sha'], path)), commit['commit']['committer']['date']


def names(text):
    return {x.strip().lower() for x in text.splitlines() if x.strip() and x[0] != '#'}


def blocked(host, known):
    labels = host.split('.')
    return any('.'.join(labels[i:]) in known for i in range(len(labels) - 1))


def hosts(text):
    """ :return: (names, addresses) in a feed, whatever its format """
    found, addresses = set(), set()
    for line in text.splitlines():
        if line.startswith('#'):
            continue
        for url in re.findall(r'https?://([^/\s"\',:]+)', line)[:1] or re.findall(r'"\s*([a-z0-9.-]+\.[a-z]{2,})\s*"', line.lower())[:1]:
            host = url.lower().rstrip('.')
            try:
                addresses.add(str(ipaddress.ip_address(host)))
            except ValueError:
                if '.' in host:
                    found.add(host)
    return found, addresses


def percent(part, whole):
    return '%d of %d, %.1f %%' % (part, whole, 100 * part / whole) if whole else 'nothing to compare'


def main():
    print('== names: blocked by the threat protection (HaGeZi TIF)')
    lists = {}
    for label, path in (('normal', 'wildcard/tif-onlydomains.txt'), ('medium', 'wildcard/tif.medium-onlydomains.txt')):
        text, when = before('hagezi/dns-blocklists', path, 24)
        lists[label] = names(text)
        print('  list "%s" of %s: %d domains' % (label, when, len(lists[label])), flush=True)
    now = names(load(RAW % ('hagezi/dns-blocklists', 'main', 'wildcard/tif-onlydomains.txt')))
    top = [x.split(',')[1].strip() for x in first(TOP).splitlines()[:10000] if ',' in x]
    # a file on GitHub or Google Drive: nobody can block the whole service
    big = set(top)
    for feed, urls in FEEDS.items():
        found, addresses = hosts('\n'.join(x for x in (first([u]) for u in (urls if 'ThreatFox' in feed else [])) if x) or ('' if 'ThreatFox' in feed else first(urls)))
        shared = {x for x in found if blocked(x, big)}
        own = found - shared
        print('%s: %d names, %d of them below one of the 10000 most visited domains, %d plain addresses' % (feed, len(found), len(shared), len(addresses)))
        for label, known in list(lists.items()) + [('normal, loaded just now', now)]:
            print('  own domains, list "%s": %s' % (label, percent(sum(blocked(x, known) for x in own), len(own))))
        print('  below big services: %s' % percent(sum(blocked(x, lists['normal']) for x in shared), len(shared)), flush=True)
    wrong = [x for x in top if blocked(x, lists['normal'])]
    print('of the 10000 most visited domains are blocked: %d %s' % (len(wrong), ', '.join(wrong[:15])))

    print('== files: known to the malware scan')
    rows = [x for x in csv.reader(io.StringIO(first(SAMPLES)), skipinitialspace=True) if len(x) > 11 and re.fullmatch('[0-9a-f]{64}', x[1])]
    if not rows:
        print('no list of samples')
        return
    known = {}
    for source in ('eset', 'sigbase'):
        known.update(hashes.parse(source, hashes.fetch(hashes.SOURCES[source]['url'])))
    clam = [x for x in rows if x[10] not in ('', 'n/a')]
    print('%d samples from %s to %s' % (len(rows), rows[-1][0], rows[0][0]))
    print('  ClamAV knew them when they were uploaded: %s' % percent(len(clam), len(rows)))
    print('  checksums of ESET and signature-base: %s' % percent(sum(any(y.lower() in known for y in x[1:4]) for x in rows), len(rows)))
    kinds = {}
    for x in rows:
        kinds.setdefault(x[6], []).append(x[10] not in ('', 'n/a'))
    for kind, values in sorted(kinds.items(), key=lambda x: -len(x[1]))[:12]:
        print('  %-8s %s' % (kind, percent(sum(values), len(values))))


if __name__ == '__main__':
    main()
