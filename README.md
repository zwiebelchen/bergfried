# Bergfried

**Deutsch** · [English](README.en.md)

[![packages](https://github.com/zwiebelchen/bergfried/actions/workflows/packages.yml/badge.svg)](https://github.com/zwiebelchen/bergfried/actions/workflows/packages.yml) [![OPNsense](https://github.com/zwiebelchen/bergfried/actions/workflows/opnsense.yml/badge.svg)](https://github.com/zwiebelchen/bergfried/actions/workflows/opnsense.yml) [![security](https://github.com/zwiebelchen/bergfried/actions/workflows/security.yml/badge.svg)](https://github.com/zwiebelchen/bergfried/actions/workflows/security.yml)

Open-Source-Plugins, die OPNsense um Funktionen einer Next-Generation-Firewall
erweitern – ohne Cloud, ohne Accounts, ohne proprietäre Komponenten, und so,
dass sich alles wie ein Teil von OPNsense anfühlt.

> OPNsense® ist eine Marke der Deciso B.V. Bergfried ist ein unabhängiges
> Projekt und nicht mit Deciso verbunden.

> **Stand:** in Entwicklung. Alle Teile haben automatische Tests (CI), auf
> einer echten OPNsense läuft nach jedem Bau ein Test mit Client, Webserver und
> Angriffen: Policies, DNS-Erzwingung, IPS, TLS-Inspection, URL-Regeln, DLP, WAF,
> zentrale Verwaltung und Hochverfügbarkeit. Ergebnisse und offene Punkte stehen in
> [TESTS.md](docs/TESTS.md). Bitte zuerst auf einer Test-Firewall ausprobieren.

## Grundsätze

1. **Nur Open Source.** Keine Cloud-Dienste, keine Accounts, keine API-Keys.
2. **Aus einem Guss.** Nur die Bausteine von OPNsense (MVC, Grids, Dialoge,
   configd, Templates, Widgets), kein eigenes Framework.
3. **Originalsoftware unverändert.** pf, Unbound, Suricata, Squid und
   nDPI werden nur konfiguriert, nie gepatcht.

## Pakete

Die Tabelle nennt den Stand im Repository. Installierbar ist, was hier als veröffentlicht steht; ein Bau dauert etwa eine halbe Stunde:
[![os-bergfried](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fzwiebelchen.github.io%2Fbergfried%2Fversions.json&query=%24%5B%27os-bergfried%27%5D&label=ver%C3%B6ffentlicht)](https://zwiebelchen.github.io/bergfried/versions.json)

| Verzeichnis | Paket | Inhalt | Version |
|---|---|---|---|
| `security/bergfried` | `os-bergfried` | Policy-Engine: Policies, Objekte, Compiler; Schichten pf, DNS (Unbound) und TLS/QUIC (Suricata); Werbefilter, DNS-Erzwingung, Bedrohungsschutz, Quarantäne, Ereignis-Log, Selbsttest, Zeitpläne, Benutzer/Gruppen in Policies, HA-Sync, Dashboard, Lobby-Widget; Gateway und Bandbreite pro Policy; Security policies mit einer Aktion pro App, SafeSearch, URL-Regeln und IPS-Profil; Übersicht, Überwachung aller Schutzarten, Freigabe neuer Geräte, zentrale Verwaltung mehrerer Firewalls, Einrichtungsassistent | 0.82 |
| `security/bergfried-suite` | `os-bergfried-suite` | Gesamtpaket ohne eigene Dateien, installiert alle Plugins | 1.1 |
| `security/bergfried-webfilter` | `os-bergfried-webfilter` | UT1-Kategorien (`category:`), Werbe-/Tracking-Listen von HaGeZi (`ads:`), Listen gegen DNS-/VPN-Umgehung (`bypass:`), Bedrohungslisten (`threat:`) | 0.8 |
| `security/bergfried-appcontrol` | `os-bergfried-appcontrol` | 217 Apps/Dienste als `app:`-Selektoren, Reiter *Applications* mit Kacheln; per DNS und TLS/QUIC-SNI, Telegram zusätzlich per Adressliste | 0.7 |
| `security/bergfried-dpi` | `os-bergfried-dpi` | Deep Packet Inspection mit nDPI: rund 490 Protokolle (`dpi:`), 33 Kategorien (`dpicat:`), unbekannte Protokolle (`dpi:unknown`); auf Wunsch im Datenpfad | 0.15 |
| `security/bergfried-tls` | `os-bergfried-tls` | TLS-Inspection mit dem unveränderten Squid-Plugin (os-squid, SSL-Bump), Dateityp-Sperren, Anbindung der Malware-Prüfung (c-icap/ClamAV); Wahl, was bei einem Ausfall gesperrt wird | 0.27 |
| `security/bergfried-identity` | `os-bergfried-identity` | Benutzer und Gruppen aus Active Directory (mehrere Domänen, nach dem Vorbild von FortiGate FSSO), Entra ID und lokale Benutzer von OpenVPN, IPsec und Captive Portal, Anmeldungen an Switch und WLAN (802.1X mit os-freeradius) | 0.18 |
| `security/bergfried-htmlfilter` | `os-bergfried-htmlfilter` | HTML-Filter in entschlüsselten Seiten: Werbung nach voller Adresse, Cookie-Hinweise, YouTube-Werbung (experimentell); URL-Regeln der Security policies; IPS im entschlüsselten Verkehr mit einer zweiten Suricata; Cloud-Dienste (CASB); Sandbox mit eigenem CAPEv2; Data Loss Prevention in Uploads; ICAP-Dienst mit adblock-rust | 0.28 |
| `security/bergfried-misp` | `os-bergfried-misp` | Bedrohungsdaten vom eigenen MISP-Server: Adressen, Domains, Datei-Hashes (ClamAV); meldet Treffer zurück (Sightings) | 0.6 |
| `security/bergfried-yara` | `os-bergfried-yara` | YARA-Regeln für die Malware-Prüfung mit ClamAV: YARA Forge (nur offene Lizenzen) und eigene Regeln | 0.8 |
| `security/bergfried-waf` | `os-bergfried-waf` | Web Application Firewall vor eigenen Webservern: Coraza mit dem OWASP Core Rule Set, erst melden, dann sperren; Anmeldung mit Entra ID oder OpenID Connect vor internen Seiten (ZTNA) | 0.9 |
| `security/bergfried-encdns` | `os-bergfried-encdns` | DoT und DoH für Clients, beantwortet vom Unbound der Firewall selbst | 0.14 |
| `security/bergfried-dnsdist` | `os-bergfried-dnsdist` | DoQ und DoH über HTTP/3 für Clients, ECH-Filter der DNS-Erzwingung; mit dnsdist, das die CI unverändert aus den OPNsense-Ports baut und im Bergfried-Repo mitliefert | 0.6 |
| `security/geoblock` | `os-geoblock` | Länder-Aliase, Länderkarte, Widget „Access map“; liefert `country:` für Bergfried, läuft auch allein | 1.2 |

Nur `os-bergfried` ist Pflicht, alle anderen Pakete sind Erweiterungen. Benötigte
Plugins von OPNsense (os-squid, os-c-icap, os-clamav) installieren sie selbst mit.

Wie gut jede Funktion erprobt ist und was bei einem Ausfall geschieht, steht im [Handbuch](docs/handbuch/bergfried-handbuch.pdf) unter *Wie gut ist was erprobt?*. Wie Sie jede Schutzfunktion selbst prüfen und was dabei herauskommen muss, steht im Kapitel *Prüfen*, mit einem Schnelltest in zehn Minuten.

## Installieren und einrichten

Paketquelle eintragen ([docs/INSTALLATION.md](docs/INSTALLATION.md)), dann:

```sh
pkg install os-bergfried-suite
```

Das Gesamtpaket installiert alle Plugins und die nötigen von OPNsense. Danach führt ein
Hinweis in der Oberfläche zum Assistenten (*Firewall ▸ Bergfried ▸ Setup assistant*).
Er lässt sich jederzeit wieder öffnen und kennt zwölf Themen:

| Thema | Inhalt |
|---|---|
| Basic protection | Bedrohungen, Werbung, DNS, Suricata, TLS-Inspection mit Virenprüfung; Empfehlungen für *Home*, *Company*, *Strict* |
| Rules for a group | Mitarbeiter, Kinder, Gäste, Server: Anwendungen, Bandbreite, SafeSearch, IPS |
| Recognise users | Active Directory, VPN, Captive Portal |
| Block countries | Länder, die eigene Dienste nicht erreichen sollen |
| Encrypted DNS | DoT und DoH für die eigenen Geräte |
| Threat data from MISP | eigener MISP-Server |
| Protect a web site of your own | Web Application Firewall, auf Wunsch nur nach Anmeldung und nur auf eigenen Geräten |
| Keep data in the house | Kontonummern, Kreditkarten, Schlüssel und eigene Begriffe in Uploads |
| Private and business accounts | erlaubte Organisationen bei Microsoft 365 und Google |
| New devices | melden oder erst nach Freigabe hineinlassen |
| Reports by mail | täglich oder wöchentlich, Meldung bei Ausfall |
| Several firewalls | zentrale Verwaltung |

Die Oberfläche gibt es auf Englisch und Deutsch, je nach Sprache in OPNsense (Menüs und Auswahlwerte bleiben englisch).
Weitere Sprachen: je Plugin eine Datei `data/bergfried/i18n/<Sprache>/<Plugin>.json`, der Test nennt fehlende Texte.

Fehlende Plugins nennt er und installiert sie auf Knopfdruck. Vor dem Start zeigt er, was er ändert. Alles lässt sich danach auf den einzelnen Seiten
anpassen.

**Hardware, grob geschätzt** (bis etwa 50 Geräte, mit OPNsense): 2 Kerne und 4 GB für Länder, Werbefilter und
Anwendungen; 4 Kerne und 8 GB mit IPS und DPI; 4 bis 8 Kerne mit AES-NI und 16 GB mit TLS-Inspection,
Virenprüfung und IPS im entschlüsselten Verkehr. Einzelheiten im Handbuch.

## Policies

*Firewall ▸ Bergfried ▸ Policies*. Eine Policy sagt: **wo** (Schnittstellen),
**wer** (lokales Netz, optional Benutzer und Gruppen), **was** (Selektoren),
**wann** (Zeitplan), **Richtung** → **Aktion** (block, reject, pass).

Selektoren haben die Form `<prefix>:<key>` und lassen sich frei mischen:

| Selektor | Paket | Beispiel |
|---|---|---|
| `custom:` | os-bergfried | eigene Objekte aus Netzen und Domains |
| `country:` | os-geoblock | `country:CN` |
| `category:`, `ads:`, `bypass:`, `threat:` | os-bergfried-webfilter | `category:gambling`, `ads:multi`, `bypass:doh`, `threat:c2` |
| `app:` | os-bergfried-appcontrol | `app:tiktok` |
| `misp:` | os-bergfried-misp | `misp:all` |
| `dpi:`, `dpicat:` | os-bergfried-dpi | `dpi:bittorrent`, `dpicat:vpn` |

Der Compiler verteilt jede Policy auf die passenden Schichten: Adressen
landen in pf-Tabellen, Domains im DNS (Unbound-DNSBL), Servernamen in
Suricata-Regeln (TLS-SNI, QUIC), Protokolle beim DPI-Daemon. Große Listen
(Werbung, Bedrohungen, DoH-Server, Kategorien) nutzt die TLS/QUIC-Schicht als
Suricata-Datasets: gut 20 Regeln pro Policy statt zwei pro Domain, auch
Subdomains werden erkannt; begrenzt nur durch den Speicher (Einstellung
„TLS/QUIC layer: names at most“, Standard 1,5 Millionen ≈ 220 MB). Die Spalte
*Entries* zeigt pro Policy, welche Schichten greifen, und warnt, wenn etwas
nicht durchgesetzt werden kann. Eigene Netze und Gateways werden nie
gesperrt („Protect own networks“).

Weitere Reiter: *Security policies*, *Applications* (Kacheln), *Ad blocking*, *DNS enforcement*,
*Threat protection*, *Objects*, *Settings* (mit Selbsttest). Das **Dashboard** (*Reporting ▸ Bergfried*) zeigt
blockierte und erlaubte DNS-Anfragen, Anwendungen pro Client, häufige Domains
ohne Anwendung, Top-Domains und -Clients, Treffer pro Policy, erkannte Protokolle und eine Länderkarte.

## Funktionen

### Security policies

Eine Policy für eine Gruppe von Clients mit einer Aktion pro Anwendung:

| Mitarbeiter | |
|---|---|
| Teams, SharePoint | Allow |
| Dropbox, AnyDesk, BitTorrent | Block |
| YouTube | Limit 5 Mbit/s (zusammen oder pro Client) |
| Unknown | Inspect (läuft weiter, steht im Ereignis-Log) |

Dazu *Reject* und *Route* (Gateway). Die erste passende Zeile gilt. Allow ist
eine Ausnahme von späteren Sperren, nur für diese Clients. Die Pipes für *Limit*
legt Bergfried im Traffic Shaper selbst an; bei HA muss der Shaper
mitsynchronisiert werden.

**IPS pro Policy:** Profile *Clients*, *Servers*, *DMZ* und *Virtual patching*
(nur CVE-Regeln) aus Emerging Threats Open, beschränkt auf das Netz der Policy,
sperrend oder nur meldend. Mit Benutzern oder Gruppen folgt das Profil dem Benutzer
an seine Adresse; An- und Abmeldungen gehen über den Kommando-Socket an das laufende
Suricata, ohne Neuladen (dafür Suricata einmal neu starten). Der Zeitplan gilt für
das IPS nicht. Dieselben Regelsätze nicht zusätzlich unter *Intrusion
Detection* aktivieren, sonst gibt es doppelte Alarme.

**SafeSearch pro Policy:** gefilterte Suche bei Google, Bing, DuckDuckGo, Ecosia und
Pixabay, eingeschränkter Modus von YouTube (moderate oder strict). Über Views von
Unbound, ohne Entschlüsselung. Gilt für Netze, nicht für Benutzer.

**URL-Regeln pro Policy:** z. B. `block example.com/games`, `allow
example.com/games/chess`, auch für Benutzer und Gruppen. Nur in Verbindungen, die die
TLS-Inspection entschlüsselt; braucht `os-bergfried-htmlfilter`. Ist dessen Dienst
nicht erreichbar, sind die Seiten offen, wenn Sie nichts anderes wählen.

### Werbefilter und Webfilter

Werbung, Tracking, Malware-Domains und Kategorien (UT1) werden per DNS
gesperrt; der Reiter *Ad blocking* pflegt dafür eine normale Policy mit
Stufen von *Light* bis *Ultimate* und eine Ausnahmeliste und zeigt oben, ob
der Filter gerade wirkt. Ein Klick auf
„Allow“ im Dashboard gibt eine Domain frei. Listen lädt jede Firewall selbst,
höchstens alle 24 Stunden.

### Application Control

217 Apps (Social Media, Streaming, Messenger, Spiele, KI, Fernwartung, VPN …)
aus den Domainlisten von v2fly, gesperrt per DNS und – mit eingeschalteter
TLS/QUIC-Schicht – anhand des Servernamens in Suricata, auch wenn ein Gerät
einen anderen DNS-Server nutzt. In entschlüsseltem Verkehr zählt auch der Name in der Anfrage
selbst (HTML-Filter ab 0.28). Ob Sperren Umgehungen standhalten, misst jeder Lauf auf einer echten OPNsense:
Von 52 Wegen sind mit 0.82 bei IPS 46 gesperrt, mit Entschlüsselung 50. Offen bleiben ECH und, ohne Entschlüsselung, ein falscher oder
fehlender Servername ([TESTS.md](docs/TESTS.md)).

Telegram verbindet sich ohne DNS direkt mit festen Adressen; dafür bringt das
Paket die offizielle Netzliste von Telegram mit, die pf auf den Schnittstellen
der Policy sperrt. Die Policy der Kacheln gilt für alle internen Schnittstellen
einschließlich OpenVPN und WireGuard.

### Routing und Bandbreite pro Anwendung

Eine Policy mit der Aktion *Pass* kann ein **Gateway** und **Pipes oder Queues**
des Traffic Shapers wählen, z. B. „Teams über WAN1, bei Ausfall WAN2“ oder
„YouTube höchstens 5 Mbit/s“. Failover, Lastverteilung und die Messung von
Latenz und Paketverlust übernimmt OPNsense selbst mit seinen Gateway-Gruppen
(*System ▸ Gateways ▸ Group*).

pf muss beim ersten Paket entscheiden und kennt dann nur die Adresse. Bergfried
liest deshalb alle 10 Sekunden den Cache von Unbound und trägt die Adressen,
die Clients für die Namen einer Anwendung bekommen haben, in die pf-Tabelle der
Policy ein (24 Stunden gültig). Für Teams, SharePoint und Exchange liegen die
von Microsoft veröffentlichten Netze bei.

Grenzen:

* Die erste Verbindung zu einer noch nie gesehenen Adresse nimmt den normalen
  Weg, bestehende Verbindungen werden nicht umgezogen.
* Die Clients müssen Unbound der Firewall fragen (siehe „DNS erzwingen“).
* Anwendungen auf gemeinsamen Servern (CDN) teilen sich Adressen. Gesperrt wird
  darum nie anhand gelernter Adressen.
* *Pass* erlaubt den Verkehr und überspringt die normalen Regeln.
* Ein Gateway gilt nur für seine IP-Version. Für IPv4 und IPv6 braucht es zwei
  Policies.

Protokoll-Selektoren (`dpi:`) in Pass-Policies sperren nicht: Sie melden das
Protokoll im Ereignis-Log und lenken ab der nächsten Verbindung. `dpi:unknown`
meint Verkehr, den nDPI weder erkennt noch am Port errät.

### MISP (os-bergfried-misp)

Fragt stündlich den eigenen [MISP](https://www.misp-project.org)-Server nach
Attributen mit `to_ids` aus veröffentlichten Events. Adressen und Domains
fließen in den Bedrohungsschutz (samt Quarantäne), Hashes werden
ClamAV-Signaturen. Warnlisten von MISP werden beachtet, private und sehr große
Netze verworfen. Ist der Server nicht erreichbar, gilt die letzte Antwort weiter.

Auf Wunsch meldet Bergfried Treffer als *Sightings* zurück: Indikator, Zeit und Name
der Firewall, nie Client oder Benutzer, je Indikator höchstens einmal pro Stunde.

### YARA (os-bergfried-yara)

ClamAV liest YARA-Regeln selbst, versteht aber nur einen Teil der Sprache. Das
Plugin lädt täglich YARA Forge (core), behält Quellen mit offener Lizenz, probiert
jede Regel mit `clamscan` aus und lässt weg, was ClamAV nicht versteht oder was auf
Programme der Firewall anspricht (es bleiben etwa 1.900 von 5.000 Regeln). Eigene
Regeln gehen auch; warum eine nicht geht, steht auf der Seite.

### Web Application Firewall (os-bergfried-waf)

Schützt eigene Webserver vor dem Internet, etwa Nextcloud, GitLab oder einen Nginx Proxy Manager. `bergfried-wafd`
entschlüsselt mit den Zertifikaten von OPNsense, prüft jede Anfrage mit [Coraza](https://github.com/corazawaf/coraza) und dem
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) und reicht sie weiter. Jede Seite beginnt mit
*Only report*; Fehlalarme schaltet ein Klick ab, möglichst nur für einen Pfad. Eine vorhandene Portweiterleitung kann
bleiben und gilt wieder, sobald die Prüfung aus ist. Auf Wunsch prüft sie auch
die Antworten der Webserver: Fehlermeldungen der Datenbank, Quelltext, Ordnerlisten, Seiten bekannter Hintertüren.
Auf derselben Schnittstelle kann zugleich Suricata im IPS-Modus laufen.

**Nur auf eigenen Geräten:** Eine Seite kann zusätzlich oder allein ein Zertifikat der eigenen CA verlangen; gesperrte
Zertifikate (CRL) kommen nicht mehr hinein. Ein gestohlenes Passwort reicht dann nicht.

**Nur nach Anmeldung (ZTNA):** Pro Seite lässt sich eine Anmeldung bei Microsoft Entra ID oder einem anderen Anbieter mit
OpenID Connect davorschalten, mit dessen Mehr-Faktor-Anmeldung und nur für gewählte Benutzer und Gruppen. Wer nicht angemeldet
ist, sieht nicht einmal die Login-Seite der Anwendung. Eine **Anmeldeseite** im internen Netz macht Entra-Benutzer für die
Policies bekannt, ohne Agent auf einem Domänencontroller.

### Bedrohungsschutz und Quarantäne (Reiter „Threat protection“)

Wie IP-Reputation und Botnetz-Sperre einer FortiGate, mit freien Listen ohne
Account (os-bergfried-webfilter, alle 4 Stunden auf Neues geprüft):

| Liste | Inhalt | Richtung |
|---|---|---|
| abuse.ch Feodo Tracker (CC0) | Steuerserver von Botnetzen | ein- und ausgehend |
| The Spamhaus Project, DROP | gekaperte und kriminelle Netze | ein- und ausgehend |
| Emerging Threats, compromised IPs (ET Open) | angreifende, kompromittierte Hosts | eingehend |
| URLhaus von abuse.ch (CC0), über malware-filter | Adressen, die gerade Schadsoftware ausliefern | ausgehend |
| OpenPhish, IPThreat, PhishTank, URLhaus, über malware-filter (CC BY-SA 4.0) | rund 17.000 Namen, vor allem Seiten bei Website-Baukästen wie pages.dev | ausgehend (DNS, TLS/QUIC) |
| URLhaus (CC0), OpenPhish, IPThreat, PhishTank, über malware-filter (CC BY-SA 4.0) | rund 300.000 einzelne schädliche Adressen unter Diensten wie GitHub, Google Docs, Dropbox | ausgehend, nur im entschlüsselten Verkehr (TLS-Inspection und HTML-Filter) |
| HaGeZi Threat Intelligence Feeds (GPL-3.0) | Malware-, Phishing- und Betrugs-Domains | ausgehend (DNS, TLS/QUIC) |

ThreatFox von abuse.ch braucht seit 2025 einen Account und fehlt deshalb.
Wie viel die Listen kennen, ist gemessen: [TESTS.md](docs/TESTS.md). Die Listen stehen auch als `threat:`-Selektoren für eigene
Policies bereit.

Die **Quarantäne** isoliert einen Client automatisch, wenn ein Ereignis auf
eine Infektion hinweist (Kontakt zu einem Botnetz-Server oder einer
Malware-Domain, IPS-Alarm der Stufe 1, Malware im Download, optional
DPI-Treffer) – wie eine „Automation Stitch“ der FortiGate. Der Client
erreicht dann nur noch das DNS der Firewall, offene Verbindungen werden
getrennt; nach der eingestellten Zeit oder per Klick ist er wieder frei.
Die Firewall selbst und Ausnahmen werden nie isoliert.

### Vorfälle

*Firewall ▸ Bergfried ▸ Incidents* fasst pro Gerät zusammen, was die Schutzarten innerhalb eines Tages gesehen haben: Schadsoftware
im Download, Kontakte zu Steuerservern, gleichmäßige Kontakte, Angriffe, Daten in Uploads. Jeder Vorfall hat ein Risiko von 0 bis 100 und einen Ablauf; ab 70
kommt auf Wunsch eine Mail, und die Quarantäne kann das Gerät isolieren. Ein Fehlalarm zählt bei diesem Gerät 90 Tage lang nicht mehr.

### Auffälliges Verhalten

Einmal pro Stunde sucht Bergfried im DNS-Log von Unbound nach Mustern, die keine Liste kennt: regelmäßige
Kontakte zu einem seltenen Server (Beaconing), DNS-Tunnel und viele nicht existierende Domains (DGA). Es sind
Hinweise im Ereignis-Log, gesperrt wird nichts.

### Geräte im Netz

Die Übersicht zeigt jedes Gerät der internen Netze mit Name (DHCP), Hersteller (MAC-Adresse) und Schutz. Ein neues
Gerät wird zum Ereignis. Policies gelten auf Wunsch für einzelne Geräte (`device:drucker`) und folgen ihnen, wenn sich die
Adresse ändert. Quelle ist nur, was OPNsense schon weiß; Bergfried sendet nichts ins Netz.
Auf Wunsch dürfen neue Geräte nur ins Internet oder gar nichts, bis sie in der Übersicht freigegeben sind.

### Datenvolumen

Wer verbraucht wie viel? Zählt pro Gerät und Benutzer, was über die Internetverbindung geht. Kontingente pro Tag, Woche oder Monat
melden, drosseln oder sperren das Internet, bis der nächste Zeitraum beginnt; DNS und die eigenen Netze funktionieren weiter.

**Zeit für Anwendungen:** zum Beispiel höchstens eine Stunde YouTube am Tag. Danach ist nur diese Anwendung gesperrt.

### Schwachstellen

Berichte von Greenbone (OpenVAS) oder CSV anderer Scanner, per Hand oder per API. Bergfried zeigt, welche Lücken Kriminelle ausnutzen
(Verzeichnis der CISA), ob das IPS sie an diesem Gerät sperrt, und markiert Angriffe, die zu einer vorhandenen Lücke passen.

### Berichte per Mail

Täglich oder wöchentlich, auf Deutsch oder Englisch: Zustand der Schutzarten, Gesperrtes, Angriffe, Verhalten,
Quarantäne. Auf Wunsch sofort eine Mail, wenn ein Schutz ausfällt. Der Mailserver kommt aus den Einstellungen von
Monit.

### Ereignis-Log und Berichte

*Firewall ▸ Bergfried ▸ Events* sammelt jede Minute alles, was Bergfried
blockiert oder meldet, an einer Stelle: pf-Treffer, DNS-Sperren,
Servernamen (TLS/QUIC), IPS-Alarme, DPI, Malware-Funde (c-icap) und
Quarantänen – jeweils mit Benutzer (os-bergfried-identity) und Policy.
Suche, Filter nach Schicht und Aktion, CSV-Export, Aufbewahrung einstellbar
(Standard 30 Tage). Das Dashboard zeigt eine Zusammenfassung (Schichten, Top-
Benutzer, Top-Quellen, Bedrohungen). Jedes Ereignis geht zusätzlich als
`key=value`-Zeile ins OPNsense-Log „bergfried“ und lässt sich unter *System ▸
Settings ▸ Logging ▸ Remote* an ein SIEM weiterleiten.

**Harmloses gesperrt?** Ein Klick auf den Haken am Ende der Zeile trägt die passende Ausnahme ein und wendet sie an: die Domain,
die Adresse oder die Seite im HTML-Filter. Stand die Adresse auf einer Bedrohungsliste, kommt vorher eine Warnung. Bei IPS, Malware, DLP und
URL-Regeln nennt Bergfried nur die richtige Stelle.

### Selbsttest

*Settings ▸ Run self test* (oder `configctl bergfried selftest`) prüft auf
der echten Firewall, ob alles Erzeugte aktiv ist: pf-Regeln und Tabellen,
NAT der DNS-Erzwingung, Bergfried-Policies in der Unbound-Blockliste,
Suricata, DPI-Daemon, Squid, verschlüsseltes DNS, Listen-Downloads, Ereignis-Log, Cron,
Quarantäne und die Agenten auf den Domänencontrollern.

### DNS erzwingen (Reiter „DNS enforcement“)

Damit DNS-Policies, Werbefilter, Statistik und TLS/QUIC-Schicht jedes Gerät
erreichen, lässt Bergfried auf den gewählten Schnittstellen nur noch das
eigene DNS zu (Ausnahmen pro Host möglich):

| Umgehung | Gegenmaßnahme |
|---|---|
| fest eingetragenes DNS (8.8.8.8 …) | Port 53 wird per NAT auf Unbound umgeleitet |
| DNS auf anderen Ports (OpenDNS 5353, Quad9 9953) | ins Internet gesperrt (ab 0.80) |
| DNS over TLS / QUIC (Android „Privates DNS“) | Port 853 nach außen gesperrt |
| DNS over HTTPS | bekannte Server gesperrt: per Name (DNS, TLS/QUIC-Schicht) und per Adresse; braucht os-bergfried-webfilter |
| Firefox-DoH, iCloud Private Relay | Canary-Domains antworten NXDOMAIN |
| QUIC / HTTP/3 | optional UDP 443 gesperrt |
| Encrypted Client Hello (ECH) | optional: HTTPS-Records werden leer beantwortet (dnsdist aus os-bergfried-dnsdist), Browser verbinden ohne ECH; läuft dnsdist nicht, geht DNS direkt an Unbound |

### Deep Packet Inspection (os-bergfried-dpi)

`bergfried-dpid` erkennt das Protokoll einer Verbindung mit [nDPI](https://github.com/ntop/nDPI) an ihren
ersten Paketen, in einer von zwei Betriebsarten:

* **An einer Kopie** (Voreinstellung, libpcap): Bei einem Treffer kommt die Gegenstelle für eine einstellbare
  Zeit in die pf-Tabelle der Policy, die laufende Verbindung wird getrennt.
* **Im Datenpfad** (*Decide in the data path*, ipfw divert): Nur die erkannte Verbindung wird getrennt, sofort und
  ohne andere Dienste auf derselben Adresse zu sperren. Im Test etwa 2,5 Gbit/s.

In beiden Fällen läuft der Verkehr weiter, wenn der Daemon ausfällt: Im Datenpfad entfernt ein Wächter dann
die Umleitung. Für einzelne Netze lässt sich dort stattdessen Sperren wählen (*Block these networks when it fails*). Der Prozess, der die Pakete auswertet, läuft ohne Rechte.

* Die ersten Pakete einer Verbindung gehen durch, bis nDPI sicher ist.
* Nur echte Erkennung sperrt; Vermutungen anhand des Ports zählen nur in der
  Statistik.
* **Lizenz:** nDPI ist LGPL-3.0, bis auf die Erkennung von TLS, QUIC, DNS und
  DHCP, die ntop nur für nicht-kommerzielle Nutzung freigibt. Standard ist der
  LGPL-Modus (in Firmen erlaubt); diese vier Protokolle deckt Bergfried mit
  DNS- und TLS/QUIC-Schicht ab. Der volle Modus ist für zu Hause gedacht.
* nDPI wird in der Version des OPNsense-Ports `net/ndpi` gebaut
  (`tools/ndpi.version`), unverändert und statisch gelinkt.

### TLS-Inspection (os-bergfried-tls)

Entschlüsseln tut das Squid-Plugin von OPNsense (os-squid) selbst – mit
seinem SSL-Bump und seiner CA. Bergfried legt fest:

* **wer**: nur gewählte Netze werden transparent auf Squid umgeleitet,
  einzelne Hosts lassen sich ausnehmen; QUIC wird für sie gesperrt;
* **was nie**: Banken, Finanzen, Software-Updates (UT1), Anwendungen mit
  Certificate Pinning, eigene Domains – angehängt an die „SSL no bump sites“
  von os-squid (die CI prüft das mit einem echten Squid);
* **Handys**: auf Wunsch wird pro Benutzer, Gerät oder Netz nur der Browser entschlüsselt, Apps laufen durch;
* **die Einrichtung**: ein Knopf schaltet Squid, SSL-Inspection, CA und auf Wunsch
  die Malware-Prüfung ein; startet Squid nicht, wird die Umleitung zurückgenommen;
* **wie Clients der CA vertrauen**: Download und Anleitung pro System.

Zusätzlich lassen sich Downloads nach Dateityp sperren (Programme, Skripte,
Office-Makros, Disk-Images, Archive – nach Dateiname und gemeldetem Typ), und
die Seite zeigt, ob die Malware-Prüfung aller Downloads über os-c-icap und
os-clamav (ICAP im Squid) eingerichtet ist. Die CI prüft mit einem echten
Squid, dass eine `.exe` in einer entschlüsselten Verbindung abgewiesen wird.

**Private und geschäftliche Konten trennen:** Bei Microsoft 365 und Google Workspace lassen sich nur die
Konten der eigenen und ausgewählter anderer Organisationen zulassen, private Microsoft-Konten sperren.
Squid trägt das in die Anmeldung ein und entfernt, was der Browser selbst dazu behauptet; die Ablehnung
kommt von Microsoft und Google.

Apps, die eine eigene CA ablehnen (unter Android fast alle), legen selbst auf. Die Seite nennt ihre Server und nimmt
sie auf Knopfdruck von der Entschlüsselung aus, nur für den betroffenen Benutzer oder das Gerät oder für alle.

Entschlüsseln ist rechtlich heikel (Fernmeldegeheimnis bei erlaubter
Privatnutzung, Mitbestimmung des Betriebsrats, DSGVO). Die Hinweise stehen
auf der Einstellungsseite und müssen bestätigt werden.

### Übersicht: welcher Schutz gilt wo?

*Firewall ▸ Bergfried ▸ Overview* zeigt jedes interne Netz und jedes Gerät, dessen
Verkehr entschlüsselt wird, mit allen Schutzarten: aktiv, eingeschaltet aber
wirkungslos (mit Grund) oder aus.

### Wenn ein Schutz ausfällt

Jede Minute prüft Bergfried, ob jeder Schutz wirklich wirkt: Findet die Virenprüfung
die EICAR-Testdatei? Meldet Suricata die Testanfrage im entschlüsselten Verkehr? Hat der
HTML-Filter Regeln? Ein Ausfall steht nach zwei Minuten in der Statusleiste von
OPNsense, im Ereignis-Log und im SIEM. Auf der Seite *TLS inspection* wählen Sie pro
Schutz, ob der Verkehr dann gesperrt wird oder ungeprüft weiterläuft.

**Stromausfall und volle Platte** (ab 0.71): Beschädigte Dateien erkennt Bergfried beim Start, bevor die Firewall
ihre Regeln lädt, und danach jede Minute. Es legt sie zur Seite, stellt sie aus der letzten guten Kopie oder aus den
Einstellungen wieder her und meldet es. Ist die Platte fast voll, meldet es das; Regeln und Listen wirken mit dem
letzten Stand weiter, und das Ereignis-Log verwirft die ältesten Einträge, statt zu wachsen. Ist sie ganz voll, kann
der Virenscan nichts mehr prüfen: Entschlüsselte Seiten laden dann nicht, außer Sie erlauben es.

### HTML-Filter (os-bergfried-htmlfilter)

Arbeitet in den Seiten, die die TLS-Inspection entschlüsselt. Squid reicht
Anfragen und HTML-Antworten per ICAP an `bergfried-icapd`:

* Werbe-Anfragen werden nach voller Adresse gesperrt (EasyList, uBlock-Listen),
  nicht nur nach Servername; weitere Listen (AdGuard, EasyPrivacy, Pop-ups, App-Banner …)
  und eigene Listen-Adressen nach Wahl;
* Seiten bekommen eine Zeile mit einem Stylesheet, das Werbeplätze und
  Cookie-Hinweise ausblendet;
* auf Wunsch (Standard: aus) beantwortet der Filter Cookie-Fragen selbst, etwa auf web.de.
  Nur dann bekommt eine Seite ein Skript, nur wo die uBlock-Liste eine Regel hat und
  nur für die gewählten Geräte. Je nach Seite ist die Antwort eine Ablehnung oder „alles akzeptieren“;
* gilt für alles, was entschlüsselt wird, oder nur für gewählte Netze und Geräte; Ausnahmen
  sind möglich. Die Seite zeigt je Netz und Gerät, ob gefiltert wird und warum nicht;
* **gefälschte Anmeldeseiten** erkennt er selbst, ohne Liste: Marke im Titel oder Bild, Frage nach Kennwort oder Karte, fremde Adresse;
  melden, warnen oder sperren. Messung vom 26.12.2026: 75 von 154 gemeldeten Seiten, Fehlalarm bei 2 von 5.000 bekannten Websites;
* YouTube-Werbung (experimentell, nur im Browser): Der Werbeplan wird aus den
  Antworten von YouTube entfernt.

Fällt der Dienst aus, laden die Seiten ungefiltert, wenn Sie nichts anderes wählen. Ist im Squid-Plugin schon
ICAP eingerichtet (Malware-Prüfung), läuft diese zuerst. Adressen besuchter
Seiten werden nicht protokolliert, nur die Zahl gesperrter Anfragen pro Server.
Sperren durch URL-Regeln stehen mit Client, Servername und Regel im Ereignis-Log.

**IPS im entschlüsselten Verkehr:** Das normale IPS sieht in TLS-Verbindungen nur
Namen und Zertifikate, auf OpenVPN und WireGuard gar nichts. Eingeschaltet auf der Seite
*TLS inspection* (auch ohne HTML-Filter), schickt der Dienst den Klartext durch eine
zweite, unveränderte Suricata, mit denselben Profilen, Netzen und Benutzern wie in den
Security policies. Weiter geht nur, was sie freigibt: Schon die erste schädliche Anfrage
erreicht den Server nicht. Gemessen in einer FreeBSD-VM: 0,05 ms pro Anfrage, 0,5 ms für eine
Seite mit 50 kB. Dafür 0,5 bis 1 GB Arbeitsspeicher zusätzlich einplanen.

**YouTube nach Kanal:** nur bestimmte Kanäle erlauben oder einzelne sperren, auf Wunsch nur für einige Geräte, Benutzer oder Gruppen. Wirkt im
Browser, nicht in der YouTube-App.

### Cloud-Dienste (os-bergfried-htmlfilter)

*Firewall ▸ Bergfried ▸ Cloud services* zeigt, welche von 63 Diensten (Cloud-Speicher, KI, Webmail, Chat, Dateiversand ...) genutzt werden,
von wem und wie viel hochgeladen wird. Regeln unterscheiden Nutzen und Hochladen, pro Benutzer, Gruppe und Gerät, auch für „alle nicht
freigegebenen Dienste“. Wirkt im entschlüsselten Verkehr.

### Sandbox (os-bergfried-htmlfilter)

*Firewall ▸ Bergfried ▸ Sandbox* führt Downloads auf einem eigenen [CAPEv2](https://github.com/kevoreilly/CAPEv2)-Server aus.
Schadsoftware wird gemeldet, für alle Weiteren gesperrt und kann das Gerät in Quarantäne bringen. Öffentliche Dienste sind ausgeschlossen.

CAPEv2 braucht einen eigenen Rechner oder eine VM mit durchgereichter Virtualisierung, in einem eigenen Netz. Das
[Handbuch](docs/handbuch/bergfried-handbuch.pdf) beschreibt im Kapitel *Sandbox* die komplette Einrichtung: Netz, Installation, Windows-VM, Token, Test und Pflege.

Auf Wunsch wartet der Browser auf einer Warteseite und bekommt die Datei erst nach dem Ergebnis. Ohne diese Option bekommt der Erste die Datei
sofort.

### Data Loss Prevention (os-bergfried-htmlfilter)

Sucht in Uploads, Formularen und Chats entschlüsselter Seiten nach Daten, die das Netz nicht verlassen dürfen: IBAN,
Kreditkarten, Steuer-ID und Rentenversicherungsnummer (nur mit richtiger Prüfziffer), private Schlüssel, eigene Wörter und
Muster sowie Teile eigener Dokumente. Regeln gelten für alle oder für einzelne Benutzer, Gruppen, Geräte und Netze. Liest auch Office-Dateien, PDF und Archive. Erst melden, dann sperren. Das Protokoll
nennt Regel, Zahl der Treffer und Dateinamen, nie die Daten selbst; von Dokumenten bleibt nur ein Fingerabdruck auf der
Firewall. Nicht sichtbar ist, was nicht entschlüsselt wird, etwa Ende-zu-Ende verschlüsselte Messenger.

### Versionen und Prüfbericht

Jede Änderung an Bergfried ist eine Version, mit Benutzer und lesbarem Unterschied. Zurückgehen ändert nur Bergfried, der Rest von OPNsense
bleibt. Der Prüfbericht stellt Schutz, Ausfälle, Änderungen und offene Lücken zusammen, mit Bezug zu BSI-Grundschutz, ISO 27001 und NIS2.

### Zentrale Verwaltung

Eine Firewall gibt Policies, Objekte, Schutzeinstellungen, HTML-Filter und DLP-Regeln an andere weiter, über deren API und
mit einem Schlüssel, der sonst nichts darf. Zuerst prüfen alle, erst wenn alle zustimmen, wird übernommen. Verliert die
Zentrale dadurch die Verbindung zu einer Firewall, kehrt diese von selbst zum vorigen Stand zurück. Jede Verteilung ist eine
Version zum Vergleichen und erneuten Verteilen; die Seite zeigt auch, ob vor Ort etwas geändert wurde und ob alle Schutzarten
arbeiten. Policies lassen sich auf Gruppen von Firewalls beschränken, eine Verteilung kann zuerst an eine Pilotgruppe gehen, und
auf Wunsch muss ein zweiter Administrator sie freigeben. Zwei eigene Rechte erlauben nur Ansehen oder nur Verteilen.
Die Listen mit Domains und Adressen lädt nur die Zentrale (bei Hochverfügbarkeit der Hauptknoten); wer fünf Stunden nichts von ihr hört, fragt selbst.

### Benutzer und Gruppen (os-bergfried-identity)

Nach dem Vorbild von FortiGate FSSO im „DC Agent Mode“:

| FortiGate | Bergfried |
|---|---|
| DC Agent auf jedem Domänencontroller | `bergfried-agent.ps1` (PowerShell, keine Fremdsoftware), geplante Aufgabe als SYSTEM |
| Collector Agent | die OPNsense selbst (API, eigener API-Benutzer mit nur diesem Recht) |
| Ereignisse 4768/4769/4624 | dieselben; 4769 hält die Anmeldung frisch |
| Gruppen per LDAP, Group Filter | LDAP-Server aus *System ▸ Access ▸ Servers*, nur Gruppen aus Policies, verschachtelt |
| Dead Entry Timeout (480 min), Ignore User List | gleich; Computer- und Systemkonten immer ignoriert |
| Firewall User Monitor | *Firewall ▸ Bergfried ▸ Users*, mit Abmelden |
| HA: Benutzerliste synchronisiert | der Agent meldet an beide Knoten |

In einer Policy stehen Benutzer unter „Users and groups“ (`group:Marketing`,
`user:jdoe`); die Policy gilt für die Adressen, an denen sie angemeldet sind.
pf übernimmt An- und Abmeldungen ohne Filter-Reload.

**Mehrere Domänen:** Es können mehrere LDAP-Server gewählt werden. Eindeutig wird eine Gruppe mit `group:Marketing@intern.example.com`
oder `group:INTERN\Marketing`.

**Entra ID:** Gruppen kommen über Microsoft Graph (`group:Marketing@entra`), nur mit Leserechten. Wer gerade an welchem Gerät
sitzt, meldet entweder der Agent (hybride Umgebungen) oder die Anmeldeseite der Web Application Firewall.

**Lokale Benutzer:** Wer sich mit einem lokalen OPNsense-Benutzer über
OpenVPN, IPsec (mobile Clients) oder das Captive Portal anmeldet, gilt ohne
Agent als angemeldet – an seiner Tunnel- bzw. Portal-Adresse, genau solange
die Verbindung besteht (Abgleich jede Minute). Gruppen sind die Gruppen unter
*System ▸ Access ▸ Groups*; gleichnamige AD-Gruppen werden zusammengeführt.
Ein LDAP-Server ist dafür nicht nötig.

**802.1X:** Wer sich am Switch oder im WLAN anmeldet, ist ebenfalls bekannt. Geprüft wird die Anmeldung von os-freeradius, das auch
das VLAN zuweist. Bergfried nimmt den geprüften Namen aus dem verschlüsselten Teil der Anmeldung, nicht den frei wählbaren offenen.

### Microsoft 365, Google Workspace und Endpoint Health (os-bergfried-identity)

**Microsoft 365:** Dateien in SharePoint, Teams und OneDrive, die jeder mit dem Link oder Personen von außerhalb öffnen können, und Programme
mit Zugriff auf Mail und Dateien. Nur mit Leserechten.

**Google Workspace:** dasselbe für Google Drive und geteilte Ablagen, ebenfalls nur mit Leserechten.

**Endpoint Health:** Zustand der Computer aus Wazuh (4 und 5) als Bedingung in Policies (`device:*healthy`, `device:*compromised` …) und als
Auslöser der Quarantäne.

### Verschlüsseltes DNS (os-bergfried-encdns)

DoT und DoH für die eigenen Clients, beantwortet vom Unbound der Firewall
selbst – OPNsense baut Unbound mit HTTP/2-Unterstützung, es braucht also keine
Zusatzsoftware. Unbound sieht die echte Client-Adresse, so gelten Werbefilter,
App-Sperren und Statistik auch für verschlüsseltes DNS. Startet Unbound mit den
neuen Optionen nicht, nimmt das Plugin sie sofort zurück.

DoQ und DoH über HTTP/3 kommen mit `os-bergfried-dnsdist` dazu (gleiche Seite).
OPNsense liefert dnsdist nicht mit; die CI baut es unverändert aus den
OPNsense-Ports gegen die Bibliotheken von OPNsense 26.7 und legt es mit den
fehlenden Bibliotheken ins Bergfried-Repo. dnsdist nimmt QUIC an und reicht
jede Anfrage mit der Client-Adresse (PROXY-Protokoll) an Unbound weiter.

### Zeitpläne

Jede Policy kann einen Zeitplan aus *Firewall ▸ Schedules* bekommen.
Bergfried wertet ihn aus wie OPNsense und prüft alle 15 Minuten; nur wenn ein
Zeitplan beginnt oder endet, wird für alle Schichten neu geladen.

### Hochverfügbarkeit (CARP/HA)

Alle Plugins melden sich bei *System ▸ High Availability* zur
Synchronisation an. Auf dem Backup-Knoten wenden die Dienste „Bergfried
policies“, „Bergfried TLS inspection“, „HTML filter“, „Encrypted DNS“, WAF, YARA, Benutzer, GeoBlock und
dnsdist die Einstellungen danach an, auch wenn etwas abgeschaltet wurde. Ein Test prüft, dass jede
Einstellung abgeglichen und jedes Template dort neu geschrieben wird. Nach jedem Bau
läuft das auf zwei OPNsense mit CARP in virtuellen Maschinen, samt Ausfall und Rückkehr des
Hauptknotens. Auf echter Hardware ist es noch nicht erprobt.

### Rückkehr zur vorigen Version

Zu jedem Plugin gibt es bis zu drei frühere Versionen
(`bergfried-rollback os-bergfried-htmlfilter-0.9`), sicherer ist ein Snapshot unter *System ▸ Snapshots*. Eine
Stückliste aller Bestandteile (SBOM, CycloneDX) liegt neben der Paketquelle:
`https://zwiebelchen.github.io/bergfried/sbom.json`. Alle Bestandteile werden täglich auf bekannte Schwachstellen geprüft
(Ablauf *security*), auch nDPI, dnsdist, Python und die benötigten Pakete von OPNsense.

## Was noch fehlt

Im Vergleich mit einer kommerziellen NGFW (z. B. FortiGate):

1. **Erprobung**: Betrieb über Wochen, Hochverfügbarkeit auf echter Hardware und viele Benutzer gleichzeitig hat noch niemand
   nachgewiesen. Der Agent für Windows, Entra ID, mehrere Domänen, MISP und CAPEv2 sind nur gegen nachgebaute Gegenstellen geprüft.
   Der Stand jeder einzelnen Funktion steht im Handbuch unter *Wie gut ist was erprobt?*
2. Identity: Terminalserver.

Reihenfolge und Lösungsweg: [docs/FAHRPLAN.md](docs/FAHRPLAN.md). Was getestet ist, mit Ergebnissen: [docs/TESTS.md](docs/TESTS.md).

Grenzen, die bleiben: Qualität und Aktualität der Signaturen (Community-Listen
statt gepflegter Herstellerdaten) und Leistung ohne Spezial-Hardware.

## API

Alles, was die Oberfläche kann, geht auch per REST-API: [docs/API.md](docs/API.md) (Englisch, aus dem Code erzeugt).

## Installieren und bedienen

**Handbuch** (PDF, Installation und Bedienung aller Plugins):
[Deutsch](docs/handbuch/bergfried-handbuch.pdf) ·
[English](docs/handbuch/bergfried-manual.pdf).
Quelltext daneben (`xelatex`), Änderungen immer in beiden Sprachen.

Schritt für Schritt – über GitHub als Paketquelle oder direkt aus dem Repo:
[docs/INSTALLATION.md](docs/INSTALLATION.md). Wie alles zusammenspielt:
[docs/ARCHITEKTUR.md](docs/ARCHITEKTUR.md).

## Bauen

Die Verzeichnisse folgen dem Aufbau von
[opnsense/plugins](https://github.com/opnsense/plugins) und nutzen dessen
Build-System unverändert. Auf einer OPNsense- oder FreeBSD-Build-Maschine:

```sh
tools/build.sh                 # alle Pakete
tools/build.sh security/bergfried
tools/build.sh --install security/bergfried   # bauen und installieren
```

Das Skript holt `opnsense/plugins` und `opnsense/core` nach `work/`, kopiert die
Bergfried-Verzeichnisse hinein und ruft dort `make package` auf. Für
os-bergfried-dpi baut es vorher nDPI (`tools/build-ndpi.sh`, braucht
`git autoconf automake libtool pkgconf gmake`). Die Pakete landen in
`work/packages/`.

Bei jedem Push auf `main` baut GitHub Actions alle Pakete in einer
FreeBSD-VM, signiert sie und veröffentlicht sie als pkg-Repository unter
`https://zwiebelchen.github.io/bergfried/repo`.

dnsdist für `os-bergfried-dnsdist` baut ein eigener Workflow (`dnsdist`,
`tools/build-dnsdist.sh`) aus dem unveränderten OPNsense-Port, wenn sich
die Version in `tools/dnsdist.conf` ändert und zusätzlich am 1. jedes Monats,
damit Sicherheitsupdates der Bibliotheken (quiche, OpenSSL …) ankommen (Dauer
etwa 25 Minuten). Die Pakete
liegen am Release `deps` und kommen bei jedem Lauf mit ins Repository.

## Tests

Alles außer der Oberfläche lässt sich ohne OPNsense testen:

```sh
python3 -m pytest security/*/tests
```

Sind die Programme installiert, prüfen die Tests mit den echten Programmen:
Suricata-Regeln (`suricata -T`), DoT und DoH mit einem echten Unbound und
der gerenderten Konfiguration, den ECH-Filter mit echtem dnsdist vor Unbound, das No-Bump-Verhalten von Squid (echter Squid
mit SSL-Bump), HTML-Filter, URL-Regeln, IPS und Ausfallverhalten mit Squid und Suricata
(`BERGFRIED_ICAPD=…/bergfried-icapd`, als root) und den DPI-Daemon gegen die Mitschnitte des nDPI-Projekts
(`BERGFRIED_DPID=…/bergfried-dpid NDPI_TESTS=<nDPI>/tests/cfgs/default/pcap`).
Die CI tut all das bei jedem Push.

## Lizenz

BSD-2-Clause, siehe [LICENSE](LICENSE). Mitgelieferte Daten und Bibliotheken
behalten ihre Lizenz: UT1 (CC BY-SA 4.0), HaGeZi und DoH-IP-blocklists
(GPL-3.0), v2fly (MIT), abuse.ch Feodo Tracker (CC0), Emerging Threats
(ET Open), nDPI (LGPL-3.0, Lizenztext im Paket os-bergfried-dpi), die
Netzliste von Telegram (offiziell veröffentlicht), EasyList (GPL-3.0/CC BY-SA 3.0),
uBlock-Listen (GPL-3.0), adblock-rust (MPL-2.0, in bergfried-icapd), Coraza (Apache-2.0, in bergfried-wafd). Im Repository mitgelieferte
Pakete behalten ihre Lizenz: dnsdist (GPL-2.0), quiche (BSD-2-Clause),
LLVM (Apache-2.0 mit LLVM-Ausnahme). Die DROP-Liste
stammt von The Spamhaus Project und ist frei nutzbar; jede Firewall lädt sie
selbst und höchstens einmal am Tag.
