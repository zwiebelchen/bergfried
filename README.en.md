# Bergfried

[Deutsch](README.md) · **English**

[![packages](https://github.com/zwiebelchen/bergfried/actions/workflows/packages.yml/badge.svg)](https://github.com/zwiebelchen/bergfried/actions/workflows/packages.yml) [![OPNsense](https://github.com/zwiebelchen/bergfried/actions/workflows/opnsense.yml/badge.svg)](https://github.com/zwiebelchen/bergfried/actions/workflows/opnsense.yml) [![security](https://github.com/zwiebelchen/bergfried/actions/workflows/security.yml/badge.svg)](https://github.com/zwiebelchen/bergfried/actions/workflows/security.yml)

Open source plugins that add the functions of a next-generation firewall to
OPNsense – no cloud, no accounts, no proprietary components, and made so that
everything feels like a part of OPNsense.

> OPNsense® is a trademark of Deciso B.V. Bergfried is an independent project
> and not affiliated with Deciso.

> **Status:** under development. All parts have automatic tests (CI). After
> every build a test with a client, a web server and attacks runs on a real OPNsense:
> policies, DNS enforcement, IPS, TLS inspection, URL rules, DLP, WAF, central
> management and high availability. Results and what is open: [TESTS.md](docs/TESTS.md)
> (German). Please try it on a test firewall first.

## Principles

1. **Open source only.** No cloud services, no accounts, no API keys.
2. **All of a piece.** Only the building blocks of OPNsense (MVC, grids, dialogs,
   configd, templates, widgets), no framework of our own.
3. **Original software unchanged.** pf, Unbound, Suricata, Squid and nDPI are
   only configured, never patched.

## Packages

The table shows the state of the repository. What can be installed is shown here as published; a build takes about half an hour:
[![os-bergfried](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fzwiebelchen.github.io%2Fbergfried%2Fversions.json&query=%24%5B%27os-bergfried%27%5D&label=published)](https://zwiebelchen.github.io/bergfried/versions.json)

| Directory | Package | Content | Version |
|---|---|---|---|
| `security/bergfried` | `os-bergfried` | Policy engine: policies, objects, compiler; layers pf, DNS (Unbound) and TLS/QUIC (Suricata); ad blocking, DNS enforcement, threat protection, quarantine, event log, self test, schedules, users/groups in policies, HA sync, dashboard, lobby widget; gateway and bandwidth per policy; security policies with one action per app, SafeSearch, URL rules and IPS profile; overview, monitoring of all protections, setup assistant, approval of new devices, central management of several firewalls | 0.82 |
| `security/bergfried-suite` | `os-bergfried-suite` | Complete package without files of its own, installs all plugins | 1.1 |
| `security/bergfried-webfilter` | `os-bergfried-webfilter` | UT1 categories (`category:`), advertisement and tracking lists of HaGeZi (`ads:`), lists against DNS/VPN circumvention (`bypass:`), threat lists (`threat:`) | 0.8 |
| `security/bergfried-appcontrol` | `os-bergfried-appcontrol` | 217 apps/services as `app:` selectors, tab *Applications* with tiles; by DNS and TLS/QUIC SNI, Telegram also by address list | 0.7 |
| `security/bergfried-dpi` | `os-bergfried-dpi` | Deep packet inspection with nDPI: about 490 protocols (`dpi:`), 33 categories (`dpicat:`), unknown protocols (`dpi:unknown`); optionally in the data path | 0.15 |
| `security/bergfried-tls` | `os-bergfried-tls` | TLS inspection with the unmodified Squid plugin (os-squid, SSL bump), blocking of file types, connection of the malware scan (c-icap/ClamAV); choice of what is blocked in case of a failure | 0.27 |
| `security/bergfried-identity` | `os-bergfried-identity` | Users and groups from Active Directory (several domains, modelled on FortiGate FSSO), Entra ID and local users of OpenVPN, IPsec and captive portal, logons at switches and in wireless networks (802.1X with os-freeradius) | 0.18 |
| `security/bergfried-htmlfilter` | `os-bergfried-htmlfilter` | HTML filter in decrypted pages: advertisements by full address, cookie notices, YouTube advertisements (experimental); URL rules of the security policies; IPS in decrypted traffic with a second Suricata; cloud services (CASB); sandbox with your own CAPEv2; data loss prevention in uploads; ICAP service with adblock-rust | 0.28 |
| `security/bergfried-misp` | `os-bergfried-misp` | Threat data from your own MISP server: addresses, domains, file hashes (ClamAV); reports hits back (sightings) | 0.6 |
| `security/bergfried-yara` | `os-bergfried-yara` | YARA rules for the malware scan with ClamAV: YARA Forge (open licences only) and your own rules | 0.8 |
| `security/bergfried-waf` | `os-bergfried-waf` | Web application firewall in front of own web servers: Coraza with the OWASP Core Rule Set, first report, then block; sign-in with Entra ID or OpenID Connect in front of internal sites (ZTNA) | 0.9 |
| `security/bergfried-encdns` | `os-bergfried-encdns` | DoT and DoH for clients, answered by the Unbound of the firewall itself | 0.14 |
| `security/bergfried-dnsdist` | `os-bergfried-dnsdist` | DoQ and DoH over HTTP/3 for clients, ECH filter of the DNS enforcement; with dnsdist, which the CI builds unchanged from the OPNsense ports and ships in the Bergfried repository | 0.6 |
| `security/geoblock` | `os-geoblock` | Country aliases, country map, widget "Access map"; provides `country:` for Bergfried, also works alone | 1.2 |

Only `os-bergfried` is required, all other packages are extensions. They install the
plugins of OPNsense they need (os-squid, os-c-icap, os-clamav) themselves.

How well every function is tested and what happens when it fails is in the [manual](docs/handbuch/bergfried-manual.pdf) at *How well is what tested?*. How to check every protection yourself, and what the result must be, is in the chapter *Checking*, with a quick test in ten minutes.

## Installation and setup

Add the package repository ([docs/INSTALLATION.md](docs/INSTALLATION.md), German; in English
in the [manual](docs/handbuch/bergfried-manual.pdf)), then:

```sh
pkg install os-bergfried-suite
```

The complete package installs all plugins and the ones of OPNsense they need. A notice in the
user interface then leads to the assistant (*Firewall ▸ Bergfried ▸ Setup assistant*). It can
be opened again at any time and knows twelve topics:

| Topic | Content |
|---|---|
| Basic protection | Threats, advertisements, DNS, Suricata, TLS inspection with malware scan; recommendations for *Home*, *Company*, *Strict* |
| Rules for a group | Employees, children, guests, servers: applications, bandwidth, SafeSearch, IPS |
| Recognise users | Active Directory, VPN, captive portal |
| Block countries | Countries that must not reach your services |
| Encrypted DNS | DoT and DoH for your own devices |
| Threat data from MISP | Your own MISP server |
| Protect a web site of your own | Web application firewall, if wanted only after sign-in and only on your own devices |
| Keep data in the house | Account numbers, credit cards, keys and your own words in uploads |
| Private and business accounts | Permitted organisations at Microsoft 365 and Google |
| New devices | report them or let them in only after approval |
| Reports by mail | daily or weekly, message about failures |
| Several firewalls | central management |

The pages are available in English and German, depending on the language in OPNsense (menus and values to choose from stay
English). Other languages: one file per plugin, `data/bergfried/i18n/<language>/<plugin>.json`; the test names missing texts.

It names missing plugins and installs them at the push of a button. Before it starts it shows
what it will change. Everything can be adjusted on the single pages afterwards.

**Hardware, roughly estimated** (up to about 50 devices, OPNsense included): 2 cores and 4 GB for countries, ad blocking
and applications; 4 cores and 8 GB with IPS and DPI; 4 to 8 cores with AES-NI and 16 GB with TLS inspection, malware scan
and IPS in decrypted traffic. Details are in the manual.

## Policies

*Firewall ▸ Bergfried ▸ Policies*. A policy says: **where** (interfaces), **who** (local
network, optionally users and groups), **what** (selectors), **when** (schedule),
**direction** → **action** (block, reject, pass).

Selectors have the form `<prefix>:<key>` and can be mixed freely:

| Selector | Package | Example |
|---|---|---|
| `custom:` | os-bergfried | your own objects of networks and domains |
| `country:` | os-geoblock | `country:CN` |
| `category:`, `ads:`, `bypass:`, `threat:` | os-bergfried-webfilter | `category:gambling`, `ads:multi`, `bypass:doh`, `threat:c2` |
| `app:` | os-bergfried-appcontrol | `app:tiktok` |
| `misp:` | os-bergfried-misp | `misp:all` |
| `dpi:`, `dpicat:` | os-bergfried-dpi | `dpi:bittorrent`, `dpicat:vpn` |

The compiler distributes every policy to the layers that fit: addresses go into pf tables,
domains into DNS (Unbound DNSBL), server names into Suricata rules (TLS SNI, QUIC), protocols to
the DPI daemon. The TLS/QUIC layer uses large lists (advertisements, threats, DoH servers,
categories) as Suricata datasets: a good 20 rules per policy instead of two per domain,
subdomains included; only memory limits them (setting "TLS/QUIC layer: names at most", 1.5
million by default, about 220 MB). The column *Entries* shows for each policy which layers
enforce it, and warns if something can not be enforced. Your own networks and gateways are never
blocked ("Protect own networks").

Other tabs: *Security policies*, *Applications* (tiles), *Ad blocking*, *DNS enforcement*,
*Threat protection*, *Objects*, *Settings* (with the self test). The **dashboard** (*Reporting ▸
Bergfried*) shows blocked and permitted DNS queries, applications per client, frequent domains
without an application, top domains and clients, hits per policy, recognised protocols and a
country map.

## Functions

### Security policies

One policy for a group of clients with one action per application:

| Employees | |
|---|---|
| Teams, SharePoint | Allow |
| Dropbox, AnyDesk, BitTorrent | Block |
| YouTube | Limit 5 Mbit/s (shared or per client) |
| Unknown | Inspect (continues, is in the event log) |

Also *Reject* and *Route* (gateway). The first matching line applies. Allow is an exception from
later blocks, only for these clients. Bergfried creates the pipes for *Limit* in the traffic
shaper itself; with HA the shaper has to be synchronised too.

**IPS per policy:** profiles *Clients*, *Servers*, *DMZ* and *Virtual patching* (CVE rules only)
from Emerging Threats Open, restricted to the network of the policy, blocking or only reporting.
With users or groups the profile follows the user to his address; logons and logoffs go through
the command socket to the running Suricata, without a reload (restart Suricata once for this). The
schedule does not apply to the IPS. Do not activate the same rule sets at *Intrusion Detection*
as well, or alarms appear twice.

**SafeSearch per policy:** filtered search with Google, Bing, DuckDuckGo, Ecosia and Pixabay,
restricted mode of YouTube (moderate or strict). With views of Unbound, without decryption.
Applies to networks, not to users.

**URL rules per policy:** e.g. `block example.com/games`, `allow example.com/games/chess`, also
for users and groups. Only in connections that TLS inspection decrypts; needs
`os-bergfried-htmlfilter`. If its service can not be reached, the pages are open unless you choose
otherwise.

### Ad blocking and web filter

Advertisements, tracking, malware domains and categories (UT1) are blocked by DNS; the tab *Ad
blocking* maintains a normal policy for this with levels from *Light* to *Ultimate* and a list of
exceptions, and shows at the top whether the filter is working. A click on "Allow" in the dashboard
releases a domain. Every firewall downloads the lists itself, at most every 24 hours.

### Application control

217 apps (social media, streaming, messengers, games, AI, remote control, VPN …) from the domain
lists of v2fly, blocked by DNS and – with the TLS/QUIC layer switched on – by the server name in
Suricata, even if a device uses another DNS server. In decrypted traffic the name in the request itself
counts as well (HTML filter since 0.28). Every run on a real OPNsense measures whether blocks withstand ways around them:
with 0.82, 46 of 52 ways are blocked with IPS and 50 with decryption. ECH stays open and, without decryption, a wrong or missing
server name ([TESTS.md](docs/TESTS.md), in German).

Telegram connects directly to fixed addresses without DNS; for this the package includes the
official list of networks of Telegram, which pf blocks on the interfaces of the policy. The policy
of the tiles applies to all internal interfaces, OpenVPN and WireGuard included.

### Routing and bandwidth per application

A policy with the action *Pass* can choose a **gateway** and **pipes or queues** of the traffic
shaper, e.g. "Teams through WAN1, WAN2 if it fails" or "YouTube at most 5 Mbit/s". OPNsense itself
takes care of failover, load balancing and the measurement of latency and packet loss with its
gateway groups (*System ▸ Gateways ▸ Group*).

pf has to decide at the first packet and then only knows the address. Bergfried therefore reads the
cache of Unbound every 10 seconds and enters the addresses that clients got for the names of an
application into the pf table of the policy (valid for 24 hours). The networks Microsoft publishes
for Teams, SharePoint and Exchange are included.

Limits:

* The first connection to an address never seen before takes the normal way, existing connections
  are not moved.
* The clients have to ask the Unbound of the firewall (see "DNS enforcement").
* Applications on shared servers (CDN) share addresses. For this reason nothing is ever blocked by
  learned addresses.
* *Pass* permits the traffic and skips the normal rules.
* A gateway only applies to its IP version. IPv4 and IPv6 need two policies.

Protocol selectors (`dpi:`) in pass policies do not block: they report the protocol in the event log
and redirect from the next connection on. `dpi:unknown` means traffic that nDPI neither recognises
nor guesses from the port.

### MISP (os-bergfried-misp)

Asks your own [MISP](https://www.misp-project.org) server every hour for attributes with `to_ids` from
published events. Addresses and domains go into the threat protection (quarantine included), hashes
become ClamAV signatures. Warning lists of MISP are respected, private and very large networks
discarded. If the server can not be reached, the last answer remains valid.

On request Bergfried reports hits back as *sightings*: indicator, time and name of the firewall, never
client or user, each indicator at most once an hour.

### YARA (os-bergfried-yara)

ClamAV reads YARA rules itself, but only understands a part of the language. The plugin downloads YARA
Forge (core) daily, keeps sources with an open licence, tries every rule with `clamscan` and leaves out
what ClamAV does not understand or what matches programs of the firewall (about 1,900 of 5,000 rules
remain). Your own rules work too; the page says why one does not.

### Web application firewall (os-bergfried-waf)

Protects own web servers from the internet, for example Nextcloud, GitLab or an Nginx Proxy Manager. `bergfried-wafd` decrypts
with the certificates of OPNsense, checks every request with [Coraza](https://github.com/corazawaf/coraza) and the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) and hands it on. Every site starts with *Only report*; one
click switches a false alarm off, if possible only for a path. An existing port forward can stay and applies again as soon as
the check is off. On request it also inspects the answers of the web servers: error messages of the
database, source code, folder listings, pages of known back doors. Suricata in IPS mode can run on the same interface.

**Only on own devices:** a site can demand a certificate of your own CA, alone or in addition; revoked certificates (CRL)
no longer get in. A stolen password is then not enough.

**Only after sign-in (ZTNA):** every site can demand a sign-in at Microsoft Entra ID or another provider with OpenID Connect,
including its multi-factor authentication and only for chosen users and groups. Without it nobody even sees the login page of
the application. A **logon page** in the internal network makes Entra users known to the policies without an agent on a domain
controller.

### Threat protection and quarantine (tab "Threat protection")

Like the IP reputation and botnet blocking of a FortiGate, with free lists without an account
(os-bergfried-webfilter, looks for news every 4 hours):

| List | Content | Direction |
|---|---|---|
| abuse.ch Feodo Tracker (CC0) | control servers of botnets | inbound and outbound |
| The Spamhaus Project, DROP | hijacked and criminal networks | inbound and outbound |
| Emerging Threats, compromised IPs (ET Open) | attacking, compromised hosts | inbound |
| URLhaus of abuse.ch (CC0), by way of malware-filter | addresses that deliver malware right now | outbound |
| OpenPhish, IPThreat, PhishTank, URLhaus, by way of malware-filter (CC BY-SA 4.0) | about 17,000 names, most of them pages at website builders like pages.dev | outbound (DNS, TLS/QUIC) |
| URLhaus (CC0), OpenPhish, IPThreat, PhishTank, by way of malware-filter (CC BY-SA 4.0) | about 300,000 single malicious addresses under services like GitHub, Google Docs, Dropbox | outbound, only in decrypted traffic (TLS inspection and HTML filter) |
| HaGeZi Threat Intelligence Feeds (GPL-3.0) | malware, phishing and scam domains | outbound (DNS, TLS/QUIC) |

ThreatFox of abuse.ch needs an account since 2025 and is therefore missing. How much the lists know
was measured: [TESTS.md](docs/TESTS.md) (German). The lists are
also available as `threat:` selectors for your own policies.

The **quarantine** isolates a client automatically when an event points to an infection (contact with a
botnet server or a malware domain, IPS alarm of level 1, malware in a download, optionally DPI hits) –
like an "automation stitch" of FortiGate. The client then only reaches the DNS of the firewall, open
connections are cut; after the chosen time or with a click it is free again. The firewall itself and
exceptions are never isolated.

### Incidents

*Firewall ▸ Bergfried ▸ Incidents* puts together per device what the protections saw within a day: malware in a download, contacts to
control servers, even contacts, attacks, data in uploads. Every incident has a risk from 0 to 100 and a timeline; from 70 on a mail can go out, and the quarantine
can isolate the device. A false alarm does not count for this device for 90 days.

### Suspicious behaviour

Once an hour Bergfried looks for patterns no list knows in the DNS log of Unbound: regular contact to a rare server
(beaconing), DNS tunnels and many domains that do not exist (DGA). These are hints in the event log, nothing is blocked.

### Devices in the network

The overview shows every device of the internal networks with name (DHCP), manufacturer (MAC address) and protection. A new
device becomes an event. Policies can apply to single devices (`device:printer`) and follow them when the address changes. The only source is what OPNsense knows already; Bergfried sends nothing into the network.
On request new devices only reach the internet, or nothing, until they are approved in the overview.

### Data volume

Who uses how much? Counts per device and user what goes through the internet connection. Quotas per day, week or month report, slow down or
block the internet until the next period begins; DNS and your own networks still work.

**Time for applications:** an hour of YouTube a day at most, for example. After that only this application is blocked.

### Vulnerabilities

Reports of Greenbone (OpenVAS) or CSV of other scanners, by hand or by API. Bergfried shows which holes criminals use (catalogue of the
CISA), whether the IPS blocks them at this device, and marks attacks that fit an existing hole.

### Reports by mail

Daily or weekly, in German or English: state of the protections, what was blocked, attacks, behaviour, quarantine. On request
a mail at once when a protection fails. The mail server comes from the settings of Monit.

### Event log and reports

*Firewall ▸ Bergfried ▸ Events* collects every minute what Bergfried blocks or reports in one place: pf
hits, DNS blocks, server names (TLS/QUIC), IPS alarms, DPI, malware (c-icap) and quarantines – each with
user (os-bergfried-identity) and policy. Search, filters by layer and action, CSV export, adjustable
retention (30 days by default). The dashboard shows a summary (layers, top users, top sources, threats).
Every event also goes to the OPNsense log "bergfried" as a `key=value` line and can be forwarded to a SIEM
at *System ▸ Settings ▸ Logging ▸ Remote*.

**Something harmless blocked?** A click on the tick at the end of the line enters and applies the right exception: the domain,
the address or the site in the HTML filter. If the address was on a list of threats, there is a warning first. For IPS, malware, DLP and
URL rules Bergfried only names the right place.

### Self test

*Settings ▸ Run self test* (or `configctl bergfried selftest`) checks on the real firewall whether
everything generated is active: pf rules and tables, NAT of the DNS enforcement, Bergfried policies in the
blocklist of Unbound, Suricata, DPI daemon, Squid, encrypted DNS, list downloads, event log, cron,
quarantine and the agents on the domain controllers.

### DNS enforcement (tab "DNS enforcement")

So that DNS policies, ad blocking, statistics and the TLS/QUIC layer reach every device, Bergfried only
permits your own DNS on the chosen interfaces (exceptions per host are possible):

| Way around | Countermeasure |
|---|---|
| fixed DNS server (8.8.8.8 …) | port 53 is redirected to Unbound with NAT |
| DNS on other ports (OpenDNS 5353, Quad9 9953) | blocked to the internet (since 0.80) |
| DNS over TLS / QUIC (Android "Private DNS") | port 853 to the outside blocked |
| DNS over HTTPS | known servers blocked: by name (DNS, TLS/QUIC layer) and by address; needs os-bergfried-webfilter |
| Firefox DoH, iCloud Private Relay | canary domains answer NXDOMAIN |
| QUIC / HTTP/3 | UDP 443 blocked, optional |
| Encrypted Client Hello (ECH) | optional: HTTPS records are answered empty (dnsdist from os-bergfried-dnsdist), browsers connect without ECH; if dnsdist does not run, DNS goes directly to Unbound |

### Deep packet inspection (os-bergfried-dpi)

`bergfried-dpid` recognises the protocol of a connection with [nDPI](https://github.com/ntop/nDPI) from its first
packets, in one of two modes:

* **On a copy** (default, libpcap): on a hit the remote address enters the pf table of the policy for an adjustable
  time and the running connection is cut.
* **In the data path** (*Decide in the data path*, ipfw divert): only the recognised connection is cut, at once and
  without blocking other services on the same address. About 2.5 Gbit/s in the test.

In both cases traffic continues when the daemon fails: in the data path a guard then removes the diversion.
There you can choose blocking for single networks instead (*Block these networks when it fails*). The process that inspects the packets has no rights.

* The first packets of a connection pass until nDPI is sure.
* Only real recognition blocks; guesses from the port only count in the statistics.
* **Licence:** nDPI is LGPL-3.0, except for the recognition of TLS, QUIC, DNS and DHCP, which ntop only
  permits for non-commercial use. The default is the LGPL mode (permitted in companies); Bergfried covers
  these four protocols with the DNS and TLS/QUIC layers. The full mode is meant for use at home.
* nDPI is built in the version of the OPNsense port `net/ndpi` (`tools/ndpi.version`), unchanged and
  statically linked.

### TLS inspection (os-bergfried-tls)

The Squid plugin of OPNsense (os-squid) does the decryption itself – with its SSL bump and its CA. Bergfried
decides:

* **who**: only chosen networks are transparently redirected to Squid, single hosts can be exempt; QUIC is
  blocked for them;
* **what never**: banks, finance, software updates (UT1), applications with certificate pinning, your own
  domains – appended to the "SSL no bump sites" of os-squid (the CI checks this with a real Squid);
* **telephones**: if wanted, only the browser is decrypted for certain users, devices or networks, apps pass;
* **the setup**: one button switches on Squid, SSL inspection, CA and, if wanted, the malware scan; if Squid
  does not start, the redirection is taken back;
* **how clients trust the CA**: download and instructions for each system.

Downloads can also be blocked by file type (programs, scripts, Office macros, disk images, archives – by file
name and reported type), and the page shows whether the malware scan of all downloads with os-c-icap and
os-clamav (ICAP in Squid) is set up. The CI checks with a real Squid that an `.exe` in a decrypted connection
is rejected.

**Separate private and business accounts:** at Microsoft 365 and Google Workspace only accounts of your own and
chosen other organisations can be permitted, private Microsoft accounts can be blocked. Squid adds this to the
sign-in and removes what the browser itself claims about it; Microsoft and Google do the refusing.

Apps that refuse a CA of your own (on Android nearly all) hang up themselves. The page names their servers and exempts
them from decryption at the push of a button, only for the user or device concerned or for all.

Decryption is legally sensitive (secrecy of telecommunications if private use is permitted, rights of a works
council, GDPR). The notes are on the settings page and have to be confirmed.

### Overview: which protection applies where?

*Firewall ▸ Bergfried ▸ Overview* shows every internal network and every device whose traffic is decrypted, with
all protections: active, switched on but without effect (with the reason) or off.

### When a protection fails

Every minute Bergfried checks whether each protection really works: does the malware scan find the EICAR test
file? Does Suricata report the test request in decrypted traffic? Does the HTML filter have rules? A failure is
in the status area of OPNsense, in the event log and in the SIEM after two minutes. On the page *TLS inspection*
you choose for each protection whether the traffic is then blocked or continues uninspected.

**Power failure and full disk** (since 0.71): Bergfried looks for damaged files at the start, before the firewall
loads its rules, and every minute after that. It puts them aside, restores them from the last good copy or from the
settings, and reports it. When the disk is almost full there is a warning; rules and lists go on with the last state,
and the event log drops its oldest entries instead of growing. When it is completely full nothing can be scanned for
malware: decrypted pages then do not load, unless you allow it.

### HTML filter (os-bergfried-htmlfilter)

Works in the pages that TLS inspection decrypts. Squid passes requests and HTML answers to `bergfried-icapd` with
ICAP:

* advertisement requests are blocked by their full address (EasyList, uBlock lists), not only by server name; more
  lists (AdGuard, EasyPrivacy, pop-ups, app banners …) and your own list addresses as you like;
* pages get a line with a style sheet that hides advertisement spaces and cookie notices;
* on request (off by default) the filter answers cookie questions itself, on web.de for example. Only then a page
  gets a script, only where the uBlock list has a rule and only for the chosen devices. Depending on the site the
  answer is a refusal or "accept all";
* applies to everything that is decrypted, or only to chosen networks and devices; exceptions are possible. The page
  shows for each network and device whether it is filtered, and why not;
* **fake sign-in pages** are recognised without any list: a brand in the title or pictures, a question for a password or
  card, a foreign address; report, warn or block. Measured on 26 December 2026: 75 of 154 reported pages, mistakes at 2 of 5,000 well-known sites;
* YouTube advertisements (experimental, in browsers only): the schedule of the advertisements is removed from the
  answers of YouTube.

If the service fails, pages load unfiltered unless you choose otherwise. If ICAP is already set up in the Squid plugin
(malware scan), it comes first. The addresses of visited pages are not logged, only the number of blocked requests per
server. Blocks by URL rules are in the event log with client, server name and rule.

**IPS in decrypted traffic:** in TLS connections the normal IPS only sees names and certificates, on OpenVPN and
WireGuard nothing at all. Switched on on the page *TLS inspection* (also without the HTML filter), the service sends the
plain text through a second, unmodified Suricata, with the same profiles, networks and users as in the security policies.
Only what it permits goes on: even the first malicious request does not reach the server. Measured in a FreeBSD VM: 0.05 ms
per request, 0.5 ms for a page of 50 kB. Allow for 0.5 to 1 GB of additional memory.

**YouTube by channel:** permit only certain channels or block some, on request only for some devices, users or groups. Works in the browser,
not in the YouTube app.

### Cloud services (os-bergfried-htmlfilter)

*Firewall ▸ Bergfried ▸ Cloud services* shows which of 63 services (cloud storage, AI, webmail, chat, file transfer ...) are used, by whom and
how much is uploaded. Rules tell using from uploading, per user, group and device, also for "all services that are not approved". Works in
decrypted traffic.

### Sandbox (os-bergfried-htmlfilter)

*Firewall ▸ Bergfried ▸ Sandbox* runs downloads on a [CAPEv2](https://github.com/kevoreilly/CAPEv2) server of your own.
Malware is reported, blocked for everybody after that and can isolate the device. Public services are refused.

CAPEv2 needs a computer of its own or a VM with nested virtualization, in a network of its own. The
[manual](docs/handbuch/bergfried-manual.pdf) describes the complete setup in the chapter *Sandbox*: network, installation, Windows VM, token, test and maintenance.

If you like, the browser waits on a page and only gets the file after the result. Without this option the first one gets the file at once.

### Data loss prevention (os-bergfried-htmlfilter)

Looks for data that must not leave the network in uploads, forms and chats of decrypted pages: IBAN, credit cards, German tax
IDs and pension insurance numbers (only with a correct check digit), private keys, your own words and patterns and parts of your
own documents. Rules apply to everybody or to single users, groups, devices and networks. Also reads office files, PDF and archives. First report, then block. The log names the rule, the number of hits
and the file, never the data; only a fingerprint of documents stays on the firewall. What is not decrypted, such as messengers
with end-to-end encryption, can not be seen.

### Versions and audit report

Every change of Bergfried is a version, with user and readable difference. Going back only changes Bergfried, the rest of OPNsense stays. The
audit report collects protections, failures, changes and open holes, with references to BSI IT-Grundschutz, ISO 27001 and NIS2.

### Central management

One firewall gives policies, objects, protection settings, HTML filter and data rules to others, over their API and with a key
that is good for nothing else. All of them check first; only when all agree the settings are used. If this cuts the connection
to a firewall, that firewall goes back to its previous state by itself. Every distribution is a version that can be compared and
distributed again; the page also shows whether something was changed locally and whether all protections work.
Policies can be limited to groups of firewalls, a distribution can go to a pilot group first, and on request a second administrator has to
approve it. Two privileges of their own allow only looking or only distributing.
Only the central firewall (or the first node of a pair) downloads the lists of domains and addresses; who does not hear from it for five hours asks the source itself.

### Users and groups (os-bergfried-identity)

Modelled on FortiGate FSSO in "DC Agent Mode":

| FortiGate | Bergfried |
|---|---|
| DC agent on every domain controller | `bergfried-agent.ps1` (PowerShell, no third-party software), scheduled task as SYSTEM |
| Collector agent | OPNsense itself (API, an API user of its own with only this privilege) |
| Events 4768/4769/4624 | the same; 4769 keeps the logon fresh |
| Groups by LDAP, group filter | LDAP server from *System ▸ Access ▸ Servers*, only groups from policies, nested |
| Dead entry timeout (480 min), ignore user list | the same; computer and system accounts are always ignored |
| Firewall user monitor | *Firewall ▸ Bergfried ▸ Users*, with logoff |
| HA: list of users synchronised | the agent reports to both nodes |

A policy names users at "Users and groups" (`group:Marketing`, `user:jdoe`); it applies to the addresses at which they are
logged on. pf takes logons and logoffs without a filter reload.

**Local users:** whoever logs on with a local OPNsense user through OpenVPN, IPsec (mobile clients) or the captive portal
counts as logged on without an agent – at the address in the tunnel or portal, exactly as long as the connection exists
(checked every minute). Groups are the groups at *System ▸ Access ▸ Groups*; AD groups of the same name are merged. An LDAP
server is not needed for this.

**802.1X:** whoever logs on at a switch or in the wireless network is known as well. os-freeradius checks the logon and also assigns the
VLAN. Bergfried takes the checked name from the encrypted part of the logon, not the open one that anybody can choose.

**Several domains:** more than one LDAP server can be chosen. `group:Marketing@intern.example.com` or `group:INTERN\Marketing`
names a group without doubt.

**Entra ID:** groups come from Microsoft Graph (`group:Marketing@entra`), with read permissions only. Who sits at which device
is reported by the agent (hybrid environments) or by the logon page of the web application firewall.

### Microsoft 365, Google Workspace and endpoint health (os-bergfried-identity)

**Microsoft 365:** files in SharePoint, Teams and OneDrive that everybody with the link or people from outside can open, and programs with
access to mail and files. With permissions to read only.

**Google Workspace:** the same for Google Drive and shared drives, also with permissions to read only.

**Endpoint health:** state of the computers from Wazuh (4 and 5) as a condition in policies (`device:*healthy`, `device:*compromised` …) and as
trigger of the quarantine.

### Encrypted DNS (os-bergfried-encdns)

DoT and DoH for your own clients, answered by the Unbound of the firewall itself – OPNsense builds Unbound with HTTP/2
support, so no additional software is needed. Unbound sees the real address of the client, so ad blocking, blocked apps and
statistics work for encrypted DNS too. If Unbound does not start with the new options, the plugin takes them back at once.

`os-bergfried-dnsdist` adds DoQ and DoH over HTTP/3 (same page). OPNsense does not ship dnsdist; the CI builds it unchanged
from the OPNsense ports against the libraries of OPNsense 26.7 and puts it into the Bergfried repository with the missing
libraries. dnsdist accepts QUIC and passes every query to Unbound with the address of the client (PROXY protocol).

### Schedules

Every policy can have a schedule from *Firewall ▸ Schedules*. Bergfried evaluates it like OPNsense and checks every 15
minutes; all layers are only reloaded when a schedule begins or ends.

### High availability (CARP/HA)

All plugins register for synchronisation at *System ▸ High Availability*. On the backup node the services "Bergfried
policies", "Bergfried TLS inspection", "HTML filter", "Encrypted DNS", WAF, YARA, users, GeoBlock and dnsdist then apply the
settings, also when something was switched off. A test checks that every setting is synchronised and every template is
written there again. After every build this runs
on two OPNsense with CARP in virtual machines, with failure and return of the main node. It has not
been tried on real hardware yet.

### Going back to the previous version

There are up to three earlier versions of each plugin (`bergfried-rollback os-bergfried-htmlfilter-0.9`); a
snapshot at *System ▸ Snapshots* is safer. A software bill of materials (SBOM, CycloneDX) is next to the repository:
`https://zwiebelchen.github.io/bergfried/sbom.json`. All parts are checked for known vulnerabilities every day (workflow
*security*), including nDPI, dnsdist, Python and the packages of OPNsense that are needed.

## What is still missing

Compared with a commercial NGFW (e.g. FortiGate):

1. **Practical experience**: nobody has shown operation over weeks, high availability on real hardware and many users at the same time yet.
   The agent for Windows, Entra ID, several domains, MISP and CAPEv2 were only tested against simulated counterparts. The state of
   every single function is in the manual at *How well is what tested?*
2. Identity: terminal servers.

Order and approach: [docs/FAHRPLAN.md](docs/FAHRPLAN.md) (German). What was tested, with results: [docs/TESTS.md](docs/TESTS.md) (German).

Limits that remain: quality and freshness of the signatures (community lists instead of maintained vendor data) and
performance without special hardware.

## API

Everything the pages can do is also possible with the REST API: [docs/API.md](docs/API.md) (made from the code).

## Documentation

**Manual** (PDF, installation and use of all plugins):
[Deutsch](docs/handbuch/bergfried-handbuch.pdf) ·
[English](docs/handbuch/bergfried-manual.pdf).
The source is next to it (`xelatex`), changes always in both languages.

Step by step – with GitHub as the package repository or directly from the source:
[docs/INSTALLATION.md](docs/INSTALLATION.md). How everything works together:
[docs/ARCHITEKTUR.md](docs/ARCHITEKTUR.md) (both German).

## Building

The directories follow the layout of [opnsense/plugins](https://github.com/opnsense/plugins) and use its build system
unchanged. On an OPNsense or FreeBSD build machine:

```sh
tools/build.sh                 # all packages
tools/build.sh security/bergfried
tools/build.sh --install security/bergfried   # build and install
```

The script fetches `opnsense/plugins` and `opnsense/core` into `work/`, copies the Bergfried directories there and runs
`make package`. For os-bergfried-dpi it builds nDPI first (`tools/build-ndpi.sh`, needs
`git autoconf automake libtool pkgconf gmake`). The packages end up in `work/packages/`.

On every push to `main` GitHub Actions builds all packages in a FreeBSD VM, signs them and publishes them as a pkg
repository at `https://zwiebelchen.github.io/bergfried/repo`.

A separate workflow (`dnsdist`, `tools/build-dnsdist.sh`) builds dnsdist for `os-bergfried-dnsdist` from the unmodified
OPNsense port when the version in `tools/dnsdist.conf` changes, and on the 1st of every month, so that security updates of
the libraries (quiche, OpenSSL …) arrive (about 25 minutes). The packages are attached to the release `deps` and are added
to the repository in every run.

## Tests

Everything but the user interface can be tested without OPNsense:

```sh
python3 -m pytest security/*/tests
```

If the programs are installed, the tests use the real ones: Suricata rules (`suricata -T`), DoT and DoH with a real Unbound
and the rendered configuration, the ECH filter with a real dnsdist in front of Unbound, the no-bump behaviour of Squid (a
real Squid with SSL bump), HTML filter, URL rules, IPS and behaviour in case of failures with Squid and Suricata
(`BERGFRIED_ICAPD=…/bergfried-icapd`, as root) and the DPI daemon against the captures of the nDPI project
(`BERGFRIED_DPID=…/bergfried-dpid NDPI_TESTS=<nDPI>/tests/cfgs/default/pcap`). The CI does all of this on every push.

## Licence

BSD-2-Clause, see [LICENSE](LICENSE). Included data and libraries keep their licence: UT1 (CC BY-SA 4.0), HaGeZi and
DoH-IP-blocklists (GPL-3.0), v2fly (MIT), abuse.ch Feodo Tracker (CC0), Emerging Threats (ET Open), nDPI (LGPL-3.0, text of
the licence in the package os-bergfried-dpi), the list of networks of Telegram (officially published), EasyList (GPL-3.0/CC
BY-SA 3.0), uBlock lists (GPL-3.0), adblock-rust (MPL-2.0, in bergfried-icapd), Coraza (Apache-2.0, in bergfried-wafd). Packages shipped in the repository keep their
licence: dnsdist (GPL-2.0), quiche (BSD-2-Clause), LLVM (Apache-2.0 with LLVM exception). The DROP list is provided by The
Spamhaus Project and is free to use; every firewall downloads it itself and at most once a day.
