# Bergfried

Open-Source-Plugins, die OPNsense um Funktionen einer Next-Generation-Firewall
erweitern – ohne Cloud, ohne Accounts, ohne proprietäre Komponenten, und so,
dass sich alles wie ein Teil von OPNsense anfühlt.

*Open source plugins adding next-generation firewall features to OPNsense,
using unmodified upstream software only.*

> OPNsense® ist eine Marke der Deciso B.V. Bergfried ist ein unabhängiges
> Projekt und nicht mit Deciso verbunden.

## Pakete

| Verzeichnis | Paket | Inhalt | Stand |
|---|---|---|---|
| `security/bergfried` | `os-bergfried` | Policy-Modell, Objekte, Compiler, pf-, DNS- und TLS/QUIC-Backend (Suricata), Werbefilter-Reiter, DNS-Erzwingung, Zeitpläne, Benutzer/Gruppen in Policies, HA-Sync, Dashboard und Lobby-Widget | 0.11 (Entwicklung) |
| `security/bergfried-appcontrol` | `os-bergfried-appcontrol` | Application Control: 67 Apps/Dienste als `app:`-Selektoren, Reiter *Applications* mit Kacheln; per DNS und TLS/QUIC-SNI | 0.2 (Entwicklung) |
| `security/bergfried-dpi` | `os-bergfried-dpi` | Deep Packet Inspection mit nDPI: rund 490 Protokolle (`dpi:`) und 33 Kategorien (`dpicat:`), z. B. BitTorrent, WireGuard, OpenVPN, Tor; pf blockiert die Gegenstelle | 0.1 (Entwicklung) |
| `security/bergfried-tls` | `os-bergfried-tls` | TLS-Inspection mit dem unveränderten Squid-Plugin (os-squid, SSL-Bump): Umleitung nur für ausgewählte Netze, QUIC-Sperre, nie entschlüsselt werden Banken, Updates, Apps mit Certificate Pinning; CA-Download mit Anleitung, Rechtshinweise | 0.1 (Entwicklung) |
| `security/bergfried-identity` | `os-bergfried-identity` | Benutzer und Gruppen aus Active Directory (wie FortiGate FSSO): Agent auf den Domänencontrollern, Benutzer-Monitor, verschachtelte Gruppen per LDAP | 0.1 (Entwicklung) |
| `security/bergfried-encdns` | `os-bergfried-encdns` | Verschlüsseltes DNS für Clients: DoT, DoH (auch HTTP/3) und DoQ über dnsdist vor Unbound, echte Client-IP per PROXY-Protokoll | 0.1 (Entwicklung) |
| `security/bergfried-webfilter` | `os-bergfried-webfilter` | Webfilter: UT1-Kategorien (`category:`) und Werbe-/Tracking-Listen von HaGeZi (`ads:`), durchgesetzt per DNS | 0.1 (Entwicklung) |
| `security/geoblock` | `os-geoblock` | Länder-Aliase, Länderkarte, Dashboard-Widget „Access map“ | 1.1 (Entwicklung); liefert Länder als `country:`-Selektoren für Bergfried, funktioniert auch allein |

### Benutzer und Gruppen (os-bergfried-identity)

Nach dem Vorbild von FortiGate FSSO im „DC Agent Mode“:

| FortiGate | Bergfried |
|---|---|
| DC Agent auf jedem Domänencontroller | `bergfried-agent.ps1` (PowerShell, keine Fremdsoftware), geplante Aufgabe als SYSTEM |
| Collector Agent | die OPNsense selbst (API `/api/bergfried/identity/ingest`, eigener API-Benutzer mit nur diesem Recht) |
| Ereignisse 4768/4769/4624 | dieselben; 4769 hält die Anmeldung frisch, solange gearbeitet wird |
| Gruppen per LDAP, Group Filter | LDAP-Server aus *System ▸ Access ▸ Servers*, nur Gruppen aus Policies, verschachtelt |
| Dead Entry Timeout (480 min), Ignore User List | gleich, Computer- und Systemkonten immer ignoriert |
| Firewall User Monitor | Reiter „Logged on users“ mit Abmelden |
| HA: Benutzerliste synchronisiert | der Agent meldet an beide Knoten |

In einer Policy stehen die Benutzer unter „Users and groups“ (`group:Marketing`,
`user:jdoe`); die Policy gilt dann für die Adressen, an denen diese Benutzer
angemeldet sind, innerhalb des lokalen Netzes. pf übernimmt An- und
Abmeldungen ohne Filter-Reload, DNS- und TLS-Schicht laden höchstens alle
30 Sekunden nach. Noch nicht wie bei FortiGate: Agentless Polling (dafür
fehlt auf OPNsense eine freie Windows-RPC-Bibliothek), Prüfung der
Arbeitsstation, Terminalserver mit mehreren Benutzern pro Adresse.

### Zeitpläne

Jede Policy kann einen Zeitplan aus *Firewall ▸ Schedules* bekommen (z. B.
„Social Media sperren während der Arbeitszeit“). Bergfried wertet ihn genauso
aus wie OPNsense bei eigenen Regeln und prüft alle 15 Minuten
(`configctl bergfried schedule`); nur wenn ein Zeitplan beginnt oder endet,
wird neu kompiliert und geladen – für alle Schichten (pf, DNS, TLS/QUIC, DPI).

### Hochverfügbarkeit (CARP/HA)

Alle Bergfried-Plugins melden sich bei *System ▸ High Availability* zur
Synchronisation an (Policies, Objekte, Einstellungen von Core, DPI,
TLS-Inspection, verschlüsseltem DNS, GeoBlock). Auf dem Backup-Knoten wendet
der Dienst „Bergfried policies“ (bzw. „Bergfried TLS inspection“,
„Encrypted DNS“) die Einstellungen danach vollständig an; Listen lädt jeder
Knoten selbst herunter.

### DNS erzwingen (Reiter „DNS enforcement“)

Damit DNS-Policies, Werbefilter, Statistik und die TLS/QUIC-Schicht wirklich
jedes Gerät erreichen, lässt Bergfried auf den gewählten Schnittstellen nur
noch das eigene DNS zu (Ausnahmen pro Host möglich):

| Umgehung | Gegenmaßnahme |
|---|---|
| fest eingetragenes DNS (8.8.8.8 …) | Port 53 wird per NAT auf Unbound umgeleitet |
| DNS over TLS / QUIC (Android „Privates DNS“) | Port 853 nach außen gesperrt |
| DNS over HTTPS | bekannte Server gesperrt: per Name (DNS, TLS/QUIC-Schicht, HaGeZi) und per Adresse (DoH-IP-blocklists); braucht os-bergfried-webfilter |
| Firefox-DoH, iCloud Private Relay | Canary-Domains antworten NXDOMAIN |
| QUIC / HTTP/3 | optional UDP 443 gesperrt |
| Encrypted Client Hello (ECH) | optional: HTTPS-Records werden leer beantwortet (dnsdist aus os-bergfried-encdns), Browser verbinden ohne ECH und der Servername bleibt sichtbar |

### Deep Packet Inspection (os-bergfried-dpi)

`bergfried-dpid` liest eine Kopie der ersten Pakete jeder Verbindung (libpcap,
nie inline), erkennt das Protokoll mit [nDPI](https://github.com/ntop/nDPI)
und trägt bei einem Treffer die Gegenstelle für eine einstellbare Zeit in die
pf-Tabelle der Policy ein; die laufende Verbindung wird getrennt. Blockieren
tut also weiterhin nur pf – fällt der Daemon aus, läuft der Verkehr weiter.

* Die ersten Pakete einer Verbindung gehen durch, bis nDPI sicher ist.
* Nur echte Erkennung blockiert: Vermutungen anhand des Ports zählen in der
  Statistik, sperren aber nichts.
* Eigene Netze, Gateways, Loopback und Multicast werden nie gesperrt.
* nDPI ist LGPL-3.0, bis auf die Dissektoren für TLS, QUIC, DNS und DHCP, die
  ntop nur für nicht-kommerzielle Nutzung freigibt. Standard ist daher der
  LGPL-Modus (in Firmen erlaubt); diese vier Protokolle deckt Bergfried mit
  DNS- und TLS/QUIC-Schicht ab. Der volle Modus ist für zu Hause gedacht.
* nDPI wird in genau der Version gebaut, die auch der OPNsense-Port `net/ndpi`
  nutzt (`tools/ndpi.version`), unverändert und statisch gelinkt.

Wie alles zusammenspielt, steht in [docs/ARCHITEKTUR.md](docs/ARCHITEKTUR.md).

### TLS-Inspection (os-bergfried-tls)

Entschlüsseln tut das Squid-Plugin von OPNsense (os-squid) selbst – mit
seinem SSL-Bump und seiner CA, ohne Änderungen. Bergfried legt fest:

* **wer**: nur die gewählten Netze werden per NAT transparent auf Squid
  umgeleitet (HTTPS, optional HTTP), einzelne Hosts lassen sich ausnehmen;
  QUIC (UDP 443) wird für sie gesperrt, damit Browser auf TCP ausweichen;
* **was nie**: Banken, Finanzen und Software-Updates (UT1-Kategorien),
  Anwendungen mit Certificate Pinning, eigene Domains. Bergfried hängt diese
  Liste an die „SSL no bump sites“ von os-squid an (Squid fügt gleichnamige
  ACLs zusammen) – die CI prüft das mit einem echten Squid;
* **wie Clients der CA vertrauen**: Download und Anleitung pro System.

Voraussetzungen: os-squid installiert, Proxy aktiv, „Transparent HTTP
proxy“ und „SSL inspection“ an, CA gewählt; die Seite meldet, was fehlt.
Entschlüsseln ist rechtlich heikel (Fernmeldegeheimnis bei erlaubter
Privatnutzung, Mitbestimmung des Betriebsrats, DSGVO); die Hinweise stehen
auf der Einstellungsseite und müssen bestätigt werden.

## Installieren

Schritt für Schritt – direkt aus dem Repo oder über GitHub als Paketquelle: [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Bauen

Die Verzeichnisse folgen dem Aufbau von
[opnsense/plugins](https://github.com/opnsense/plugins) und nutzen dessen
Build-System unverändert. Auf einer OPNsense- oder FreeBSD-Build-Maschine:

```sh
tools/build.sh                 # alle Pakete
tools/build.sh security/bergfried
```

Das Skript holt `opnsense/plugins` und `opnsense/core` nach `work/`, kopiert die
Bergfried-Verzeichnisse hinein und ruft dort `make package` auf. Die fertigen
Pakete landen in `work/packages/`.

Zum schnellen Testen direkt auf einer Test-Firewall:

```sh
tools/build.sh --install security/bergfried
```

## Tests

Alles außer der Oberfläche lässt sich ohne OPNsense testen:

```sh
python3 -m pytest security/*/tests
```

Für den DPI-Daemon baut `tools/build-ndpi.sh` nDPI, danach
`make -C security/bergfried-dpi/contrib NDPI_PREFIX=…`; mit
`BERGFRIED_DPID=…/bergfried-dpid NDPI_TESTS=<nDPI>/tests/cfgs/default/pcap`
laufen die Tests gegen die Mitschnitte aus dem nDPI-Projekt.

Sind `suricata` und `dnsdist` installiert, prüfen die Tests die erzeugten
Suricata-Regeln (`suricata -T`) und die dnsdist-Konfiguration
(`dnsdist --check-config`) mit den echten Programmen; die CI tut das bei
jedem Push.

## Lizenz

BSD-2-Clause, siehe [LICENSE](LICENSE). Mitgelieferte Daten und Bibliotheken
behalten ihre Lizenz: UT1 (CC BY-SA 4.0), HaGeZi und DoH-IP-blocklists (GPL-3.0), v2fly (MIT),
nDPI (LGPL-3.0, Lizenztext im Paket os-bergfried-dpi).
