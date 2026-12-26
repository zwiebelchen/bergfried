#!/usr/bin/env python3
"""
How many fake sign-in pages does the HTML filter recognise by itself, and how often is it wrong?

    python3 tools/fake-pages.py <bergfried-icapd> [number of well-known sites]

Reads pages as text, nothing of them is run, kept or answered, and nothing is entered anywhere:
  * addresses reported as phishing right now (OpenPhish), as far as they still answer
  * genuine sign-in pages and the start pages of well-known sites, where every finding is a mistake
  * with a number: that many of the most visited sites (Tranco) and a quarter as many below .de, .at and .ch: the start page
    and the sign-in page that it links to, at most two requests for each site
Prints numbers and the names of genuine sites, no addresses of fakes.
"""
import collections
import concurrent.futures
import html
import io
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile

FEEDS = ['https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt']
TOP = 'https://tranco-list.eu/top-1m.csv.zip'
BRANDS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'security/bergfried-htmlfilter/src/opnsense/data/bergfried/htmlfilter/brands.json')
AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) Gecko/20100101 Firefox/150.0'
GENUINE = '''login.microsoftonline.com login.live.com accounts.google.com appleid.apple.com www.icloud.com www.paypal.com/signin www.amazon.de/ap/signin www.amazon.com www.facebook.com/login www.instagram.com/accounts/login/ www.netflix.com/login www.linkedin.com/login
github.com/login gitlab.com/users/sign_in bitbucket.org/account/signin/ id.atlassian.com/login www.dropbox.com/login store.steampowered.com/login/ discord.com/login www.roblox.com/login www.coinbase.com/signin accounts.binance.com/en/login www.kraken.com/sign-in web.telegram.org web.whatsapp.com
www.gmx.net web.de www.t-online.de email.t-online.de www.ionos.de/login www.vodafone.de/meinvodafone/account/login www.sparkasse.de www.sparkasse-koelnbonn.de www.berliner-sparkasse.de www.haspa.de www.volksbank-stuttgart.de www.berliner-volksbank.de www.vr.de www.dkb.de banking.dkb.de www.ing.de www.comdirect.de www.commerzbank.de www.postbank.de
www.n26.com www.consorsbank.de www.targobank.de www.santander.de www.raiffeisen.at www.raiffeisen.ch www.sparkasse.at www.erstebank.at www.ubs.com www.postfinance.ch www.elster.de/eportal/login www.dhl.de www.dpd.com www.myhermes.de www.ups.com www.fedex.com www.ebay.de/signin www.kleinanzeigen.de/m-einloggen.html www.booking.com www.airbnb.de/login
account.adobe.com auth.services.adobe.com www.docusign.com wetransfer.com/log-in login.yahoo.com www.reddit.com/login x.com/login www.tiktok.com/login www.twitch.tv/login www.spotify.com/de/login accounts.spotify.com open.spotify.com www.disneyplus.com/login auth.openai.com chatgpt.com claude.ai/login www.canva.com/login www.notion.so/login slack.com/signin trello.com/login zoom.us/signin
www.shopify.com/login wordpress.com/log-in www.wix.com www.squarespace.com/login www.strato.de/apps/CustomerService login.salesforce.com login.xing.com www.zalando.de/login www.otto.de www.mediamarkt.de www.saturn.de www.lidl.de www.ikea.com/de/de/profile/login www.bahn.de www.lufthansa.com www.adac.de www.check24.de/unifiedlogin www.heise.de/sso/login www.golem.de account.spiegel.de forum.golem.de
www.computerbase.de/forum/login/ www.chip.de www.drwindows.de www.borncity.com www.macuser.de/login www.apfeltalk.de www.android-hilfe.de/login/ steamdb.info www.steamgifts.com www.reichelt.de www.notebooksbilliger.de www.alternate.de www.cyberport.de www.gog.com www.humblebundle.com www.g2a.com www.paysafecard.com www.klarna.com/de app.klarna.com stripe.com dashboard.stripe.com/login'''.split()


def page(url, size=1 << 20):
    request = urllib.request.Request(url, headers={'User-Agent': AGENT, 'Accept': 'text/html', 'Accept-Language': 'de,en;q=0.8'})
    with urllib.request.urlopen(request, timeout=15) as answer:
        if 'html' not in (answer.headers.get('Content-Type') or ''):
            return None
        return urllib.parse.urlsplit(answer.geturl()).hostname, answer.read(size)


def judge(binary, url):
    """ :return: (outcome, title, host) """
    try:
        found = page(url)
    except Exception as exc:
        return 'gone', type(exc).__name__, ''
    if not found or len(found[1]) < 100:
        return 'gone', 'no page', ''
    host, text = found
    result = subprocess.run([binary, '-page', BRANDS, host], input=text, capture_output=True, timeout=60).stdout.decode().strip()
    title = re.search(rb'<title[^>]*>([^<]{0,80})', text, re.I)
    return result, (title.group(1) if title else b'').decode('utf-8', 'replace').strip(), host



SIGN_IN = re.compile(r'(log-?in|sign-?in|signin|anmeld|einlogg|/account|/konto|/auth|/sso)', re.I)


def sites(count):
    """ the most visited names, and some of the German speaking countries, which are rare among the first """
    with urllib.request.urlopen(TOP, timeout=120) as answer:
        lines = zipfile.ZipFile(io.BytesIO(answer.read())).read('top-1m.csv').decode().split()
    names = [x.split(',')[1] for x in lines]
    near = [x for x in names[count:] if x.endswith(('.de', '.at', '.ch'))]
    return names[:count] + near[:count // 4]


def visit(binary, name):
    """ :return: [(kind, outcome, host)] of the start page and the sign-in page behind it """
    for start in ('https://www.' + name, 'https://' + name):
        try:
            found = page(start)
            break
        except Exception:
            found = None
    if not found or len(found[1]) < 100:
        return []
    host, text = found
    pages = [('start', host, text)]
    for link in re.findall(rb'<a[^>]{1,400}?href=["\']([^"\'#]{1,400})["\']', text, re.I):
        link = html.unescape(link.decode('utf-8', 'replace'))
        if SIGN_IN.search(link):
            address = urllib.parse.urljoin('https://%s/' % host, link)
            try:
                found = page(address) if address.startswith('https://') else None
            except Exception:
                found = None
            if found and len(found[1]) >= 100:
                pages.append(('sign-in', *found))
            break
    result = []
    for kind, host, text in pages:
        try:
            done = subprocess.run([binary, '-page', BRANDS, host], input=text, capture_output=True, timeout=60)
            result.append((kind, done.stdout.decode().strip() if done.returncode == 0 else 'crash', host))
        except subprocess.TimeoutExpired:
            result.append((kind, 'slow', host))
    return result


def many(binary, count):
    names = sites(count)
    with concurrent.futures.ThreadPoolExecutor(48) as pool:
        found = [x for y in pool.map(lambda x: visit(binary, x), names) for x in y]
    for kind in ('start', 'sign-in'):
        some = [x for x in found if x[0] == kind]
        counts = collections.Counter(x[1].split(' ')[0] for x in some)
        print('%s pages of %d well-known sites: %d answered, %s' % (kind, len(names), len(some), dict(counts)))
    for kind, outcome, host in found:
        if outcome != 'nothing':
            print('  mistake? %s %s: %s' % (kind, host, outcome))


def main(binary):
    with urllib.request.urlopen(FEEDS[0], timeout=60) as answer:
        fakes = sorted({x.strip() for x in answer.read().decode().splitlines() if x.startswith('http')})
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        results = list(pool.map(lambda x: judge(binary, x), fakes))
        genuine = list(pool.map(lambda x: judge(binary, 'https://' + x), GENUINE))
    there = [x for x in results if x[0] != 'gone']
    counts = collections.Counter(x[0].split(' ')[0] for x in there)
    print('reported addresses: %d, still a page: %d' % (len(fakes), len(there)))
    print('recognised at once: %d, as soon as the field for the password appears: %d, not recognised: %d' % (counts['fake'], counts['waits'], counts['nothing']))
    print('brands: %s' % collections.Counter(re.sub(r'.*fake page of (.*)\?.*', r'\1', x[0]) for x in there if x[0] != 'nothing').most_common(20))
    print('titles of pages that were not recognised: %s' % collections.Counter(x[1] for x in there if x[0] == 'nothing').most_common(60))
    good = [x for x in genuine if x[0] != 'gone']
    wrong = [(x[2], x[0]) for x in good if x[0] != 'nothing']
    print('genuine pages: %d of %d answered, mistakes: %d %s' % (len(good), len(GENUINE), len(wrong), wrong))


if len(sys.argv) > 2:
    many(os.path.abspath(sys.argv[1]), int(sys.argv[2]))
else:
    main(os.path.abspath(sys.argv[1]))
