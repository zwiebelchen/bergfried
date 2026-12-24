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
import datetime
import io
import ipaddress
import json
import os
import re
import urllib.parse
import urllib.request
import zipfile


RAW = 'https://raw.githubusercontent.com/%s/%s/%s'
FEEDS = {
    'malware addresses (URLhaus)': ['https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt', 'https://curbengh.github.io/malware-filter/urlhaus-filter-domains-online.txt'],
    'new phishing of the day (Phishing.Database)': [RAW % ('Phishing-Database/Phishing.Database', 'master', 'phishing-domains-NEW-today.txt'),
                                                    RAW % ('mitchellkrogza/Phishing.Database', 'master', 'phishing-domains-NEW-today.txt')],
    'phishing (OpenPhish)': [RAW % ('openphish/public_feed', 'refs/heads/main', 'feed.txt'), 'https://openphish.com/feed.txt'],
}
# single addresses, the same lists as in lib/providers/threat.py of os-bergfried-webfilter
LINKS = {'fake pages': 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-ag.txt', 'malware': 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-ag-online.txt'}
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
        for url in re.findall(r'https?://([^/\s"\',:]+)', line)[:1] or re.findall(r'^\s*([a-z0-9.-]+\.[a-z0-9-]+)\s*$', line.lower())[:1]:
            host = url.lower().rstrip('.')
            try:
                addresses.add(str(ipaddress.ip_address(host)))
            except ValueError:
                if '.' in host:
                    found.add(host)
    return found, addresses


def links(big, now):
    """ under large services: how much of the current feeds is in the lists that are built twice a day, by name or by address? """
    print('== below large services: names and single addresses of malware-filter')
    known, entries = set(), set()
    for label, url in LINKS.items():
        lines = [re.sub(r'\^?(\$[a-z,]+)?$', '', x.strip()[2:]).replace('&amp;', '&') for x in first([url]).splitlines() if x.startswith('||')]
        known |= {x.lower() for x in lines if '/' not in x}
        entries |= {x.rstrip('/') for x in lines if '/' in x}
        print('  list of %s: %d names, %d addresses' % (label, sum('/' not in x for x in lines), sum('/' in x for x in lines)))
    print('  names that are not in the normal list: %d, below large services %d' % (sum(not blocked(x, now) for x in known), sum(not blocked(x, now) and blocked(x, big) for x in known)))
    for feed in ('phishing (OpenPhish)', 'new phishing of the day (Phishing.Database)'):
        found = set()
        for line in first(FEEDS[feed]).splitlines():
            url = re.match(r'(?:https?://)?([^/\s:]+)(?::\d+)?(/\S*)?$', line.strip())
            if url:
                found.add((url.group(1).lower(), url.group(2) or ''))
        for title, part in (('below large services', {x for x in found if blocked(x[0], big)}), ('own domains', {x for x in found if not blocked(x[0], big)})):
            old = {x for x in part if blocked(x[0], now)}
            name = {x for x in part if blocked(x[0], known)}
            path = {x for x in part if any(x[0] + y in entries for y in (x[1].rstrip('/'), x[1].split('?')[0].rstrip('/')))}
            print('  %s, %s: normal list %s; names %d; addresses %d; together %s' % (feed, title, percent(len(old), len(part)), len(name), len(path), percent(len(old | name | path), len(part))), flush=True)


def percent(part, whole):
    return '%d of %d, %.1f %%' % (part, whole, 100 * part / whole) if whole else 'nothing to compare'


def main():
    print('== names: blocked by the threat protection (HaGeZi TIF)')
    lists = {}
    for label, path, hours in [('normal', 'wildcard/tif-onlydomains.txt', x) for x in (24, 12, 8, 6, 4, 2)] + [('medium', 'wildcard/tif.medium-onlydomains.txt', 24)]:
        text, when = before('hagezi/dns-blocklists', path, hours)
        label += ', loaded %d hours ago' % hours
        lists[label] = names(text)
        print('  list "%s" of %s: %d domains' % (label, when, len(lists[label])), flush=True)
    now = names(load(RAW % ('hagezi/dns-blocklists', 'main', 'wildcard/tif-onlydomains.txt')))
    top = [x.split(',')[1].strip() for x in first(TOP).splitlines()[:10000] if ',' in x]
    # a file on GitHub or Google Drive: nobody can block the whole service
    big = set(top)
    for feed, urls in FEEDS.items():
        found, addresses = hosts(first(urls))
        shared = {x for x in found if blocked(x, big)}
        own = found - shared
        print('%s: %d names, %d of them below one of the 10000 most visited domains, %d plain addresses' % (feed, len(found), len(shared), len(addresses)))
        for label, known in list(lists.items()) + [('normal, loaded just now', now)]:
            print('  own domains, list "%s": %s' % (label, percent(sum(blocked(x, known) for x in own), len(own))))
        print('  below big services: %s' % percent(sum(blocked(x, now) for x in shared), len(shared)), flush=True)
    wrong = [x for x in top if blocked(x, now)]
    links(big, now)
    print('of the 10000 most visited domains are blocked: %d %s' % (len(wrong), ', '.join(wrong[:15])))


if __name__ == '__main__':
    main()
