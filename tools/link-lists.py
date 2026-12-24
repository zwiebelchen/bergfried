#!/usr/bin/env python3
""" the shape of free lists that name single addresses (not whole names) under large services; prints nothing that can be opened """
import collections
import re
import urllib.request

LISTS = (
    'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-ag-online.txt',
    'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt',
    'https://malware-filter.gitlab.io/malware-filter/phishing-filter-ag.txt',
    'https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt',
    'https://urlhaus.abuse.ch/downloads/text_online/',
    'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt',
    'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt',
    'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt',
)
for url in LISTS:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'bergfried'}), timeout=60) as answer:
            text = answer.read(100 << 20).decode('utf-8', 'replace')
            headers = {x: answer.headers.get(x) for x in ('ETag', 'Last-Modified', 'Content-Length')}
    except Exception as exc:
        print('\n== %s\n   not available: %s' % (url, exc))
        continue
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    print('\n== %s\n   %d lines, %.1f MB, %s' % (url, len(lines), len(text) / 1e6, headers))
    for x in [x for x in lines if x[0] in '!#'][:8]:
        print('   ' + x[:140])
    entries = [x for x in lines if x[0] not in '!#']
    shapes = collections.Counter(re.sub(r'[a-z0-9]+', 'a', re.sub(r'%[0-9A-Fa-f]{2}', 'a', re.sub(r'^(\|\||https?://)?[^/^$]+', r'\1HOST', x)), flags=re.I)[:50] for x in entries)
    for shape, count in shapes.most_common(14):
        print('   %7d  %s' % (count, shape))
    print('   endings: %s' % collections.Counter(re.findall(r'\$[a-z,]+$|\^$', x)[0] if re.findall(r'\$[a-z,]+$|\^$', x) else 'none' for x in entries).most_common(6))
    hosts = collections.Counter()
    for x in entries:
        found = re.match(r'(?:\|\||https?://)?([^/^$:?]+)(?::\d+)?/[^$^]', x)
        if found:
            hosts[found.group(1).lower()] += 1
    print('   with a path: %d under %d names, most: %s' % (sum(hosts.values()), len(hosts), hosts.most_common(25)))
