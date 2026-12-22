#!/usr/bin/env python3
"""
Generate the Bergfried application catalog from v2fly/domain-list-community
(MIT license, https://github.com/v2fly/domain-list-community).

    git clone --depth 1 https://github.com/v2fly/domain-list-community /tmp/v2fly
    python3 tools/gen_apps.py /tmp/v2fly security/bergfried-appcontrol/src/opnsense/data/bergfried

Writes catalog/app.json (selectors app:<key>) and apps/<key>.txt with one
entry per line: "*.example.com" = domain and subdomains, "example.com" = exact.
Domains shared by several applications are reported, they would block more
than one service. Applications that connect to fixed addresses without DNS get
apps/<key>.net from the official list of the provider (NETWORKS).
"""
import json
import os
import sys
import urllib.request

# key: (v2fly list, display name, category)
APPS = {
    # social media
    'facebook': ('facebook', 'Facebook', 'Social media'),
    'instagram': ('instagram', 'Instagram', 'Social media'),
    'threads': ('threads', 'Threads', 'Social media'),
    'tiktok': ('tiktok', 'TikTok', 'Social media'),
    'x': ('twitter', 'X (Twitter)', 'Social media'),
    'reddit': ('reddit', 'Reddit', 'Social media'),
    'linkedin': ('linkedin', 'LinkedIn', 'Social media'),
    'pinterest': ('pinterest', 'Pinterest', 'Social media'),
    'snapchat': ('snap', 'Snapchat', 'Social media'),
    'tumblr': ('tumblr', 'Tumblr', 'Social media'),
    'imgur': ('imgur', 'Imgur', 'Social media'),
    'quora': ('quora', 'Quora', 'Social media'),
    # messaging
    'whatsapp': ('whatsapp', 'WhatsApp', 'Messaging'),
    'telegram': ('telegram', 'Telegram', 'Messaging'),
    'signal': ('signal', 'Signal', 'Messaging'),
    'discord': ('discord', 'Discord', 'Messaging'),
    'line': ('line', 'LINE', 'Messaging'),
    'viber': ('viber', 'Viber', 'Messaging'),
    # video and music
    'youtube': ('youtube', 'YouTube', 'Streaming'),
    'netflix': ('netflix', 'Netflix', 'Streaming'),
    'twitch': ('twitch', 'Twitch', 'Streaming'),
    'kick': ('kick', 'Kick', 'Streaming'),
    'disneyplus': ('disney', 'Disney+', 'Streaming'),
    'primevideo': ('primevideo', 'Prime Video', 'Streaming'),
    'hbo': ('hbo', 'HBO Max', 'Streaming'),
    'dazn': ('dazn', 'DAZN', 'Streaming'),
    'vimeo': ('vimeo', 'Vimeo', 'Streaming'),
    'dailymotion': ('dailymotion', 'Dailymotion', 'Streaming'),
    'spotify': ('spotify', 'Spotify', 'Music'),
    'deezer': ('deezer', 'Deezer', 'Music'),
    'tidal': ('tidal', 'TIDAL', 'Music'),
    'soundcloud': ('soundcloud', 'SoundCloud', 'Music'),
    # gaming
    'steam': ('steam', 'Steam', 'Gaming'),
    'epicgames': ('epicgames', 'Epic Games', 'Gaming'),
    'xbox': ('xbox', 'Xbox Live', 'Gaming'),
    'playstation': ('playstation', 'PlayStation Network', 'Gaming'),
    'nintendo': ('nintendo', 'Nintendo', 'Gaming'),
    'roblox': ('roblox', 'Roblox', 'Gaming'),
    'ea': ('ea', 'EA', 'Gaming'),
    'blizzard': ('blizzard', 'Battle.net (Blizzard)', 'Gaming'),
    'riot': ('riot', 'Riot Games', 'Gaming'),
    'ubisoft': ('ubisoft', 'Ubisoft', 'Gaming'),
    'rockstar': ('rockstar', 'Rockstar Games', 'Gaming'),
    'supercell': ('supercell', 'Supercell', 'Gaming'),
    # artificial intelligence
    'openai': ('openai', 'ChatGPT / OpenAI', 'AI'),
    'anthropic': ('anthropic', 'Claude / Anthropic', 'AI'),
    'gemini': ('google-gemini', 'Google Gemini', 'AI'),
    'perplexity': ('perplexity', 'Perplexity', 'AI'),
    'deepseek': ('deepseek', 'DeepSeek', 'AI'),
    'huggingface': ('huggingface', 'Hugging Face', 'AI'),
    # file sharing and cloud storage
    'dropbox': ('dropbox', 'Dropbox', 'File sharing'),
    'onedrive': ('onedrive', 'OneDrive', 'File sharing'),
    'mega': ('mega', 'MEGA', 'File sharing'),
    'icloud': ('icloud', 'iCloud', 'File sharing'),
    # conferencing and remote access
    'zoom': ('zoom', 'Zoom', 'Conferencing'),
    'webex': ('webex', 'Webex', 'Conferencing'),
    'teamviewer': ('teamviewer', 'TeamViewer', 'Remote access'),
    # anonymizers
    'tor': ('torproject', 'Tor Project', 'VPN and anonymizers'),
    'nordvpn': ('nordvpn', 'NordVPN', 'VPN and anonymizers'),
    'vpnservices': ('category-vpnservices', 'VPN services (all known)', 'VPN and anonymizers'),
    # shopping
    'amazon': ('amazon', 'Amazon', 'Shopping'),
    'ebay': ('ebay', 'eBay', 'Shopping'),
    'alibaba': ('alibaba', 'AliExpress / Alibaba', 'Shopping'),
    # other
    'medium': ('medium', 'Medium', 'Other'),
    'bilibili': ('bilibili', 'Bilibili', 'Streaming'),
}


# official network lists of applications that do not need DNS to connect
NETWORKS = {
    'telegram': 'https://core.telegram.org/resources/cidr.txt',
}


# shared infrastructure: blocking one service through these domains would break
# many others (AWS, CDNs, Google APIs), they are never part of an application
SHARED_INFRA = {
    'amazonaws.com', 'cloudfront.net', 'akamai.net', 'akamaized.net', 'akamaihd.net', 'akamaiedge.net',
    'edgekey.net', 'edgesuite.net', 'azureedge.net', 'azurefd.net', 'windows.net', 'fastly.net',
    'fastlylb.net', 'cloudflare.com', 'cloudflare.net', 'cdn.cloudflare.net', 'googleapis.com',
    'gstatic.com', 'google.com', 'googleusercontent.com', 'apple.com', 'microsoft.com', 'live.com',
    'office.com', 'office.net', 'msftconnecttest.com', 'gvt1.com', 'gvt2.com', 'doubleclick.net',
}


# lists not followed when included (e.g. "Amazon" shopping must not block AWS)
SKIP_INCLUDES = {'aws', 'microsoft', 'google', 'apple', 'cloudflare'}


def parse(data_dir, name, seen=None):
    """ :return: {entry: wildcard} following include: lines, skipping ads, keywords and regexps """
    seen = seen if seen is not None else set()
    if name in seen:
        return {}
    seen.add(name)
    result = {}
    path = os.path.join(data_dir, 'data', name)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    for line in open(path, encoding='utf-8'):
        line = line.split('#')[0].strip()
        if not line:
            continue
        parts = line.split()
        entry, attrs = parts[0], [x for x in parts[1:] if x.startswith('@')]
        if '@ads' in attrs:
            continue
        if entry.startswith('include:'):
            if entry[8:] in SKIP_INCLUDES:
                print('  skip include %s in %s' % (entry[8:], name))
            else:
                result.update(parse(data_dir, entry[8:], seen))
            continue
        domain = entry.split(':', 1)[1] if entry.startswith(('full:', 'domain:')) else entry
        if domain.lower() in SHARED_INFRA:
            print('  skip shared infrastructure %s in %s' % (domain, name))
            continue
        elif entry.startswith('full:'):
            result.setdefault(entry[5:].lower(), False)
        elif entry.startswith('domain:'):
            result[entry[7:].lower()] = True
        elif ':' not in entry:
            result[entry.lower()] = True
    return result


def main(data_dir, target):
    os.makedirs(os.path.join(target, 'catalog'), exist_ok=True)
    os.makedirs(os.path.join(target, 'apps'), exist_ok=True)
    owners = {}
    items, groups = {}, {}
    for key, (source, name, category) in sorted(APPS.items()):
        entries = parse(data_dir, source)
        with open(os.path.join(target, 'apps', '%s.txt' % key), 'w') as handle:
            for entry in sorted(entries):
                handle.write('%s%s\n' % ('*.' if entries[entry] else '', entry))
                if key != 'vpnservices':
                    owners.setdefault(entry, []).append(key)
        items[key] = name
        groups[key] = category
        print('%-14s %5d domains' % (key, len(entries)))
    with open(os.path.join(target, 'catalog', 'app.json'), 'w') as handle:
        json.dump({
            'prefix': 'app', 'label': 'Application',
            'items': dict(sorted(items.items(), key=lambda x: x[1].lower())),
            'groups': groups,
            'source': 'v2fly/domain-list-community (MIT)'
        }, handle, indent=1, ensure_ascii=False)
    for key, url in sorted(NETWORKS.items()):
        with urllib.request.urlopen(url, timeout=30) as response:
            nets = [x.strip() for x in response.read().decode().splitlines() if x.strip() and not x.startswith('#')]
        with open(os.path.join(target, 'apps', '%s.net' % key), 'w') as handle:
            handle.write('# %s, official list of its networks (%s)\n' % (items[key], url))
            handle.write('# The apps connect to these addresses directly, without DNS.\n')
            handle.write(''.join('%s\n' % x for x in nets))
        print('%-14s %5d networks' % (key, len(nets)))
    shared = {k: v for k, v in owners.items() if len(v) > 1}
    for entry, keys in sorted(shared.items()):
        print('shared: %s -> %s' % (entry, ', '.join(keys)))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
