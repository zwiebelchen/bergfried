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
    # office and collaboration
    'slack': ('slack', 'Slack', 'Office and collaboration'),
    'zoho': ('zoho', 'Zoho', 'Office and collaboration'),
    'notion': ('notion', 'Notion', 'Office and collaboration'),
    'trello': ('trello', 'Trello', 'Office and collaboration'),
    'atlassian': ('atlassian', 'Atlassian (Jira, Confluence)', 'Office and collaboration'),
    'evernote': ('evernote', 'Evernote', 'Office and collaboration'),
    'figma': ('figma', 'Figma', 'Office and collaboration'),
    'canva': ('canva', 'Canva', 'Office and collaboration'),
    'adobe': ('adobe', 'Adobe', 'Office and collaboration'),
    'salesforce': ('salesforce', 'Salesforce', 'Office and collaboration'),
    'protonmail': ('protonmail', 'Proton Mail', 'Office and collaboration'),
    'tuta': ('tutanota', 'Tuta', 'Office and collaboration'),
    'lark': ('lark', 'Lark', 'Office and collaboration'),
    # development
    'github': ('github', 'GitHub', 'Development'),
    'gitlab': ('gitlab', 'GitLab.com', 'Development'),
    'docker': ('docker', 'Docker Hub', 'Development'),
    'pastebin': ('pastebin', 'Pastebin', 'Development'),
    # more messaging and social media
    'messenger': ('messenger', 'Facebook Messenger', 'Messaging'),
    'matrix': ('matrix', 'Matrix', 'Messaging'),
    'teamspeak': ('teamspeak', 'TeamSpeak', 'Messaging'),
    'kakao': ('kakao', 'KakaoTalk', 'Messaging'),
    'bluesky': ('bluesky', 'Bluesky', 'Social media'),
    'vk': ('vk', 'VK', 'Social media'),
    'xiaohongshu': ('xiaohongshu', 'Xiaohongshu (RedNote)', 'Social media'),
    # more artificial intelligence
    'xai': ('xai', 'Grok (xAI)', 'AI'),
    'githubcopilot': ('github-copilot', 'GitHub Copilot', 'AI'),
    'cursor': ('cursor', 'Cursor', 'AI'),
    'windsurf': ('windsurf', 'Windsurf', 'AI'),
    'elevenlabs': ('elevenlabs', 'ElevenLabs', 'AI'),
    'metaai': ('meta-ai', 'Meta AI', 'AI'),
    'manus': ('manus', 'Manus', 'AI'),
    'aiservices': ('category-ai-!cn', 'AI services (all known)', 'AI'),
    # more streaming, music, gaming
    'hulu': ('hulu', 'Hulu', 'Streaming'),
    'plex': ('plex', 'Plex', 'Streaming'),
    'plutotv': ('plutotv', 'Pluto TV', 'Streaming'),
    'rumble': ('rumble', 'Rumble', 'Streaming'),
    'sky': ('sky', 'Sky', 'Streaming'),
    'appletv': ('apple-tvplus', 'Apple TV+', 'Streaming'),
    'applemusic': ('apple-music', 'Apple Music', 'Music'),
    'bandcamp': ('bandcamp', 'Bandcamp', 'Music'),
    'gog': ('gog', 'GOG', 'Gaming'),
    'mojang': ('mojang', 'Minecraft (Mojang)', 'Gaming'),
    'wargaming': ('wargaming', 'Wargaming', 'Gaming'),
    'itchio': ('itchio', 'itch.io', 'Gaming'),
    # more file sharing, networks, shopping, finance
    'netdisks': ('category-netdisk-!cn', 'Cloud storage (all known)', 'File sharing'),
    'tailscale': ('tailscale', 'Tailscale', 'VPN and anonymizers'),
    'tunnels': ('category-proxy-tunnels', 'Proxy and tunnel services', 'VPN and anonymizers'),
    'shopee': ('shopee', 'Shopee', 'Shopping'),
    'booking': ('booking', 'Booking.com', 'Shopping'),
    'airbnb': ('airbnb', 'Airbnb', 'Shopping'),
    'paypal': ('paypal', 'PayPal', 'Finance'),
    'binance': ('binance', 'Binance', 'Finance'),
    'cryptocurrency': ('category-cryptocurrency', 'Cryptocurrency (all known)', 'Finance'),
    'stripe': ('stripe', 'Stripe', 'Finance'),
    'n26': ('n26', 'N26', 'Finance'),
    'wise': ('wise', 'Wise', 'Finance'),
    'poe': ('poe', 'Poe', 'AI'),
    'bitwarden': ('bitwarden', 'Bitwarden', 'Passwords'),
    'lastpass': ('lastpass', 'LastPass', 'Passwords'),
    'zendesk': ('zendesk', 'Zendesk', 'Office and collaboration'),
    'patreon': ('patreon', 'Patreon', 'Social media'),
    'jetbrains': ('jetbrains', 'JetBrains', 'Development'),
    'stackexchange': ('stackexchange', 'Stack Overflow / Stack Exchange', 'Development'),
    'curseforge': ('curseforge', 'CurseForge', 'Gaming'),
    'nexusmods': ('nexusmods', 'Nexus Mods', 'Gaming'),
    'faceit': ('faceit', 'FACEIT', 'Gaming'),
    'hoyoverse': ('hoyoverse', 'HoYoverse (Genshin Impact)', 'Gaming'),
    'wish': ('wish', 'Wish', 'Shopping'),
    'uber': ('uber', 'Uber', 'Other'),
    'duolingo': ('duolingo', 'Duolingo', 'Other'),
    'speedtest': ('ookla-speedtest', 'Speedtest (Ookla)', 'Other'),
}


# applications without a v2fly list: (domains with subdomains, display name, category)
OWN = {
    # domains and networks: https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges
    'teams': (['teams.microsoft.com', 'teams.cloud.microsoft', 'teams.live.com', 'lync.com', 'skype.com'],
              'Microsoft Teams', 'Conferencing'),
    'sharepoint': (['sharepoint.com', 'sharepointonline.com', 'svc.ms'],
                   'SharePoint / OneDrive for Business', 'Office and collaboration'),
    'exchange': (['outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft', 'smtp.office365.com',
                  'outlook.com', 'mx.microsoft'], 'Exchange Online / Outlook', 'Office and collaboration'),
    'mscopilot': (['copilot.microsoft.com', 'copilot.cloud.microsoft'], 'Microsoft Copilot', 'AI'),
    'googlemeet': (['meet.google.com'], 'Google Meet', 'Conferencing'),
    'googledrive': (['drive.google.com', 'docs.google.com'], 'Google Drive and Docs', 'File sharing'),
    'gmail': (['mail.google.com', 'gmail.com'], 'Gmail', 'Office and collaboration'),
    'wetransfer': (['wetransfer.com', 'we.tl'], 'WeTransfer', 'File sharing'),
    'anydesk': (['anydesk.com'], 'AnyDesk', 'Remote access'),
    'rustdesk': (['rustdesk.com'], 'RustDesk (public servers)', 'Remote access'),
    'nomachine': (['nomachine.com'], 'NoMachine', 'Remote access'),
    'mistral': (['mistral.ai'], 'Mistral AI', 'AI'),
    'midjourney': (['midjourney.com'], 'Midjourney', 'AI'),
    'crunchyroll': (['crunchyroll.com'], 'Crunchyroll', 'Streaming'),
    'ardmediathek': (['ardmediathek.de', 'daserste.de'], 'ARD Mediathek', 'Streaming'),
    'zdf': (['zdf.de'], 'ZDF', 'Streaming'),
    'joyn': (['joyn.de'], 'Joyn', 'Streaming'),
    'protonvpn': (['protonvpn.com'], 'Proton VPN', 'VPN and anonymizers'),
    'surfshark': (['surfshark.com'], 'Surfshark', 'VPN and anonymizers'),
    'expressvpn': (['expressvpn.com'], 'ExpressVPN', 'VPN and anonymizers'),
    'mullvad': (['mullvad.net'], 'Mullvad VPN', 'VPN and anonymizers'),
    'zerotier': (['zerotier.com'], 'ZeroTier', 'VPN and anonymizers'),
    'temu': (['temu.com'], 'Temu', 'Shopping'),
    'shein': (['shein.com'], 'SHEIN', 'Shopping'),
    'etsy': (['etsy.com'], 'Etsy', 'Shopping'),
    'zalando': (['zalando.de', 'zalando.com'], 'Zalando', 'Shopping'),
    'box': (['box.com', 'boxcdn.net', 'box.net'], 'Box', 'File sharing'),
    'pcloud': (['pcloud.com', 'pcloud.link'], 'pCloud', 'File sharing'),
    'gofile': (['gofile.io'], 'Gofile', 'File sharing'),
    'swisstransfer': (['swisstransfer.com'], 'SwissTransfer', 'File sharing'),
    'mediafire': (['mediafire.com'], 'MediaFire', 'File sharing'),
    'deepl': (['deepl.com'], 'DeepL', 'AI'),
    'characterai': (['character.ai'], 'Character.AI', 'AI'),
    'openrouter': (['openrouter.ai'], 'OpenRouter', 'AI'),
    'lovable': (['lovable.dev', 'lovable.app'], 'Lovable', 'AI'),
    'replit': (['replit.com', 'replit.dev'], 'Replit', 'AI'),
    'suno': (['suno.com', 'suno.ai'], 'Suno', 'AI'),
    'grammarly': (['grammarly.com', 'grammarly.io'], 'Grammarly', 'AI'),
    'miro': (['miro.com'], 'Miro', 'Office and collaboration'),
    'monday': (['monday.com'], 'monday.com', 'Office and collaboration'),
    'asana': (['asana.com'], 'Asana', 'Office and collaboration'),
    'clickup': (['clickup.com'], 'ClickUp', 'Office and collaboration'),
    'hubspot': (['hubspot.com', 'hubspot.net', 'hubapi.com'], 'HubSpot', 'Office and collaboration'),
    'docusign': (['docusign.com', 'docusign.net'], 'Docusign', 'Office and collaboration'),
    'servicenow': (['servicenow.com', 'service-now.com'], 'ServiceNow', 'Office and collaboration'),
    'datev': (['datev.de'], 'DATEV', 'Office and collaboration'),
    'personio': (['personio.de', 'personio.com'], 'Personio', 'Office and collaboration'),
    'airtable': (['airtable.com'], 'Airtable', 'Office and collaboration'),
    'onepassword': (['1password.com', '1password.eu', '1password.ca'], '1Password', 'Passwords'),
    'goto': (['goto.com', 'gotomeeting.com', 'logmein.com', 'logmeininc.com', 'logmeinrescue.com'], 'GoTo / LogMeIn', 'Remote access'),
    'splashtop': (['splashtop.com', 'splashtop.eu'], 'Splashtop', 'Remote access'),
    'parsec': (['parsec.app'], 'Parsec', 'Remote access'),
    'chromeremote': (['remotedesktop.google.com'], 'Chrome Remote Desktop', 'Remote access'),
    'jitsi': (['meet.jit.si'], 'Jitsi Meet (public server)', 'Conferencing'),
    'loom': (['loom.com'], 'Loom', 'Conferencing'),
    'threema': (['threema.ch'], 'Threema', 'Messaging'),
    'wire': (['wire.com'], 'Wire', 'Messaging'),
    'rtlplus': (['rtlplus.de', 'rtlplus.com', 'tvnow.de'], 'RTL+', 'Streaming'),
    'waipu': (['waipu.tv'], 'waipu.tv', 'Streaming'),
    'zattoo': (['zattoo.com'], 'Zattoo', 'Streaming'),
    'arte': (['arte.tv'], 'ARTE', 'Streaming'),
    'magentatv': (['magentatv.de'], 'MagentaTV', 'Streaming'),
    'ardaudiothek': (['ardaudiothek.de', 'ardsounds.de'], 'ARD Sounds / Audiothek', 'Music'),
    'audible': (['audible.de', 'audible.com'], 'Audible', 'Music'),
    'qobuz': (['qobuz.com'], 'Qobuz', 'Music'),
    'lichess': (['lichess.org'], 'Lichess', 'Gaming'),
    'chesscom': (['chess.com'], 'Chess.com', 'Gaming'),
    'geforcenow': (['geforcenow.com', 'nvidiagrid.net'], 'GeForce NOW', 'Gaming'),
    'kleinanzeigen': (['kleinanzeigen.de', 'ebay-kleinanzeigen.de'], 'Kleinanzeigen', 'Shopping'),
    'vinted': (['vinted.de', 'vinted.com', 'vinted.net'], 'Vinted', 'Shopping'),
    'otto': (['otto.de'], 'OTTO', 'Shopping'),
    'coinbase': (['coinbase.com'], 'Coinbase', 'Finance'),
    'klarna': (['klarna.com'], 'Klarna', 'Finance'),
    'revolut': (['revolut.com'], 'Revolut', 'Finance'),
    'traderepublic': (['traderepublic.com'], 'Trade Republic', 'Finance'),
    'tinder': (['tinder.com', 'gotinder.com'], 'Tinder', 'Social media'),
    'bumble': (['bumble.com'], 'Bumble', 'Social media'),
    'onlyfans': (['onlyfans.com'], 'OnlyFans', 'Social media'),
    'substack': (['substack.com'], 'Substack', 'Social media'),
    'strava': (['strava.com'], 'Strava', 'Other'),
    'komoot': (['komoot.com', 'komoot.de'], 'komoot', 'Other'),
}


# official network lists of applications that do not need DNS to connect
NETWORKS = {
    'telegram': 'https://core.telegram.org/resources/cidr.txt',
}


# networks published on a page: gateway and bandwidth rules work from the first packet on.
# STEER_ONLY: the networks are shared by Microsoft 365 services, never block by them.
M365 = 'https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges'
STEER_ONLY = {
    'teams': (M365, ['52.112.0.0/14', '52.122.0.0/15', '2603:1027::/48', '2603:1037::/48', '2603:1047::/48',
                     '2603:1057::/48', '2603:1063::/38', '2620:1ec:6::/48', '2620:1ec:40::/42']),
    'sharepoint': (M365, ['13.107.136.0/22', '40.108.128.0/17', '52.104.0.0/14', '104.146.128.0/17',
                          '150.171.40.0/22', '2603:1061:1300::/40', '2603:1063:6000::/35', '2620:1ec:8f8::/46',
                          '2620:1ec:908::/46', '2a01:111:f402::/48']),
    'exchange': (M365, ['13.107.6.152/31', '13.107.18.10/31', '13.107.128.0/22', '40.96.0.0/13', '40.104.0.0/15',
                        '52.96.0.0/14', '131.253.33.215/32', '132.245.0.0/16', '150.171.32.0/22',
                        '204.79.197.215/32', '2603:1006::/36', '2603:1016::/36', '2603:1026::/36',
                        '2603:1036::/36', '2603:1046::/36', '2603:1056::/36']),
}


# servers missing in the list of v2fly, found with tools/app-quality.py. "=" in front: only this name.
ADDED = {
    'goto': ['getgo.com', 'cdngetgo.com', 'getgocdn.com', 'getgoservices.com', 'getgoservices.net', 'expertcity.com', 'goto-rtc.com', 'gotoconference.com', 'gotomeet.at', 'gotomeet.me',
             'gotoroom.com', 'gototraining.com', 'gotowebinar.com', 'joinwebinar.com', 'gotoassist.com', '=api-pub.mltree.net'],
    'geforcenow': ['=gx.nvidia.com', '=kaizen.nvidia.com', '=nvgs.nvidia.com', '=userstore.nvidia.com'],
    'salesforce': ['marketingcloudapis.com'],
    'line': ['line-website.com'],
    'tiktok': ['tik-tokcdn.com', '=tiktokcdn.liveplay.myqcloud.com', 'byteoversea.com', 'ibyteimg.com', 'byteicdn.com', '=p16-va-default.akamaized.net'],
    'snapchat': ['feelinsonice.com', 'sc-jpl.com', 'sc-prod.net', '=feelinsonice.appspot.com', '=feelinsonice-hrd.appspot.com'],
    'blizzard': ['blzstatic.com', '=blz-contentstack-assets.akamaized.net', '=blz-contentstack-images.akamaized.net', '=bnetaccount.akamaized.net',
                 '=blzprofile.akamaized.net', '=bnetstorefront.akamaized.net'],
    'dailymotion': ['dai.ly'],
    'disneyplus': ['disneyplus.net', 'disney-plus.com'],
    'primevideo': ['aiv-delivery.net'],
    'epicgames': ['epicgames.net'],
    'teams': ['microsoftstream.com', '=teams-ring.msedge.net'],
    'nordvpn': ['nordaccount.com', 'nordsec.com', 'napps-1.com', 'napps-2.com'],
    'protonvpn': ['protonvpn.net', '=vpn-api.proton.me'],
    'vk': ['vkvideo.ru'],
    'temu': ['kwcdn.com'],
    'shein': ['ltwebstatic.com'],
    'ebay': ['ebaydesc.com', 'ebaystratus.com'],
    'webex': ['webexcontent.com'],
    'viber': ['viber.it'],
    'dazn': ['daznedge.net', '=dcavoddazn.akamaized.net'],
    'spotify': ['spotilocal.com', '=spotify-com.akamaized.net', '=spotify.edgekey.net'],
    'hulu': ['=assetshuluimcom-a.akamaihd.net', '=ibhuluimcom-a.akamaihd.net'],
    'facebook': ['=fbstatic-a.akamaihd.net'],
    'gmail': ['=inbox.google.com', 'mail.google'],
    'googledrive': ['=docs.googleusercontent.com', '=drive-thirdparty.googleusercontent.com', '=drivefrontend-pa.googleapis.com'],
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


def additions(key):
    """ :return: {entry: wildcard} """
    return {x.lstrip('='): not x.startswith('=') for x in ADDED.get(key, [])}


def main(data_dir, target):
    os.makedirs(os.path.join(target, 'catalog'), exist_ok=True)
    os.makedirs(os.path.join(target, 'apps'), exist_ok=True)
    owners = {}
    items, groups = {}, {}
    for key, (source, name, category) in sorted(APPS.items()):
        entries = parse(data_dir, source)
        entries.update(additions(key))
        with open(os.path.join(target, 'apps', '%s.txt' % key), 'w') as handle:
            for entry in sorted(entries):
                handle.write('%s%s\n' % ('*.' if entries[entry] else '', entry))
                if not APPS[key][0].startswith('category-'):
                    owners.setdefault(entry, []).append(key)
        items[key] = name
        groups[key] = category
        print('%-14s %5d domains' % (key, len(entries)))
    for key, (domains, name, category) in sorted(OWN.items()):
        with open(os.path.join(target, 'apps', '%s.txt' % key), 'w') as handle:
            entries = dict({x: True for x in domains}, **additions(key))
            handle.write(''.join('%s%s\n' % ('*.' if entries[x] else '', x) for x in sorted(entries)))
        for entry in entries:
            owners.setdefault(entry, []).append(key)
        items[key] = name
        groups[key] = category
    for key, (url, nets) in sorted(STEER_ONLY.items()):
        with open(os.path.join(target, 'apps', '%s.steer' % key), 'w') as handle:
            handle.write('# %s, networks published by the provider (%s)\n' % (items[key], url))
            handle.write('# Shared by several services: only for gateway and bandwidth, never to block.\n')
            handle.write(''.join('%s\n' % x for x in nets))
    with open(os.path.join(target, 'catalog', 'app.json'), 'w') as handle:
        json.dump({
            'prefix': 'app', 'label': 'Application',
            'items': dict(sorted(items.items(), key=lambda x: x[1].lower())),
            'groups': groups,
            # collections, a single application with the same name goes first in reports
            'broad': sorted(k for k, v in APPS.items() if v[0].startswith('category-')),
            'source': 'v2fly/domain-list-community (MIT)'
        }, handle, indent=1, ensure_ascii=False)
    for key, url in sorted(NETWORKS.items()):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                payload = response.read().decode()
        except OSError as exc:
            print('%-14s networks kept, download failed: %s' % (key, exc))
            continue
        nets = [x.strip() for x in payload.splitlines() if x.strip() and not x.startswith('#')]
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
