# Bergfried – Architektur

Bergfried erweitert OPNsense um Funktionen einer Next-Generation-Firewall.
Dabei gelten drei Regeln:

1. **Nur Open Source.** Keine Cloud-Dienste, keine Accounts, keine API-Keys.
2. **Aus einem Guss.** Bergfried nutzt nur die Bausteine von OPNsense
   (MVC-Modelle, Grids, Dialoge, configd, Templates, Widgets) und bringt kein
   eigenes CSS oder JavaScript-Framework mit.
3. **Originalsoftware unverändert.** pf, Unbound, Suricata usw. werden nur
   über ihre Konfiguration angesteuert, nie gepatcht.

## Bausteine

```
                 GUI: Firewall ▸ Bergfried
        ┌──────────────────────────────────────────┐
        │ Policies   Objects   Settings     [Apply]│
        └───────────────┬──────────────────────────┘
                        │ config.xml  (//OPNsense/Bergfried)
                        ▼
            Template OPNsense/Bergfried/policy.json
                        │
                        ▼
        ┌──────────── Compiler (bergfried.py) ────────────┐
        │  Providers lösen Selektoren auf:                 │
        │   custom:<uuid>   country:DE   service:m365 …    │
        │  ⇒ Resolution = Netze + Domains                  │
        │                                                  │
        │  Backends übersetzen in die Engines:             │
        │   pf       Tabellen + Filterregeln   (v0.1)      │
        │   dns      Domains über DNSBL/Unbound (v0.4)     │
        │   sni      TLS/QUIC-SNI über Suricata (v0.7)     │
        └──────────────────────────────────────────────────┘
                        │
                        ▼
      bergfried_firewall() registriert Regeln + Tabellen
      bei jedem Filter-Reload (pf bleibt die einzige
      Stelle, die durchsetzt)
```

## Das Policy-Modell

Eine Policy beantwortet: **wo, wer, was, welche Richtung → welche Aktion.**

| Feld | Bedeutung |
|---|---|
| `sequence` | Reihenfolge, die erste passende Policy gewinnt |
| `action` | `block`, `reject`, `pass` |
| `traffic` | `outbound`: lokales Netz → Auswahl (z. B. Clients zu einer App)<br>`inbound`: Auswahl → lokales Netz (z. B. Länder zu einem veröffentlichten Dienst) |
| `interfaces` | Interfaces, auf denen der Verkehr die Firewall erreicht |
| `ipprotocol` | `inet`, `inet6`, `inet46` |
| `network` | lokale Seite: `any`, Netz, Host oder Firewall-Alias |
| `selectors` | entfernte Seite: Liste von Selektoren (siehe unten) |
| `log` | Treffer im Firewall-Live-Log mit Label „Bergfried: …“ |

**Eigene Netze schützen** (Einstellung *Protect own networks*, Standard an):
Alle direkt angeschlossenen Netze der Firewall – auch das WAN-Segment des
Providers – und die Gateways werden nie von einer Policy erfasst, selbst wenn
eine Auswahl sie enthält (z. B. weil die Länderdaten das Provider-Netz einem
gesperrten Land zuordnen). Technisch landen sie als negierte Einträge
(`!netz`) in jeder pf-Tabelle; pf wertet den längsten passenden Präfix aus.
Die Liste wird bei jedem Filter-Reload neu ermittelt, also auch nach einer
neuen WAN-Adresse.

Bergfried-Regeln haben die Priorität **150000**. Sie greifen damit nach den
Systemregeln und **vor** den Floating- (200000) und Interface-Regeln (400000).
Eine `pass`-Policy überspringt also die normalen Regeln. Das ist gewollt, z. B.
für Ausnahmen wie „Microsoft 365 immer erlauben“.

Später kommen hinzu: Benutzer und Gruppen (Identity-Plugin) und Zeitpläne.

## Selektoren

Ein Selektor ist ein String `<prefix>:<key>`:

| Prefix | Herkunft | Status |
|---|---|---|
| `custom` | Objekte unter *Firewall ▸ Bergfried ▸ Objects* | v0.1 |
| `country` | os-geoblock (Daten von GeoBlock, kein eigener Download) | v0.2 |
| `service` | Internet-Service-Katalog (M365, AWS …) | geplant |
| `app` | os-bergfried-appcontrol: 67 Anwendungen, Daten aus v2fly/domain-list-community (MIT), ohne gemeinsame Infrastruktur (AWS, CDNs, Google-/Microsoft-Basisdomains) | v0.6 |
| `category` | os-bergfried-webfilter: UT1-Kategorien (CC BY-SA 4.0) | v0.4 |
| `ads` | os-bergfried-webfilter: HaGeZi-Listen (GPL-3.0), `light` … `ultimate`, `popupads`, `fake`, `tif` | v0.4 |

### Provider-Vertrag

Ein Plugin, das Selektoren liefern will, installiert zwei Dinge:

**1. Ein Python-Modul** unter
`/usr/local/opnsense/scripts/bergfried/lib/providers/<name>.py`:

```python
from . import BaseProvider, Resolution

PREFIX = 'country'

class Provider(BaseProvider):
    def resolve(self, key):
        """'DE' -> Resolution(networks=[...]); None, wenn unbekannt"""

    def update(self):
        """Daten herunterladen/aktualisieren (stündlich per Cron),
        Katalog schreiben; True, wenn sich etwas geändert hat"""
```

**2. Einen Katalog** (für die Auswahl in der GUI) als JSON, entweder statisch
im Paket unter `/usr/local/opnsense/data/bergfried/catalog/<prefix>.json` oder
zur Laufzeit von `update()` geschrieben nach
`/var/db/bergfried/catalog/<prefix>.json`:

```json
{"prefix": "country", "label": "Country", "items": {"DE": "Germany", "FR": "France"}}
```

Erlaubt sind Prefixe aus `[a-z0-9_]`, Keys aus `[a-zA-Z0-9_-.]`.

Eine `Resolution` kann zusätzlich `warnings` enthalten (z. B. „noch keine
Länderdaten“); sie erscheinen in der GUI bei der Policy. Ein Provider, der
beim Laden scheitert, wird übersprungen und im Systemlog gemeldet.

### Backend-Vertrag

Ein Backend bekommt die normalisierte Policy und pro Policy eine `Resolution`
(Netze + Domains) und schreibt die Konfiguration seiner Engine. Es meldet pro
Policy Einträge und Warnungen zurück; die GUI zeigt beides in der Spalte
„Entries“. Was ein Backend nicht durchsetzen kann (z. B. Domains ohne
DNS-Backend), erscheint dort als Warnung, nie stillschweigend.

## DNS-Backend

Domains (aus Objekten, Kategorien, Werbelisten) setzt Bergfried über den
DNS-Blocklistenfilter (DNSBL) von Unbound durch. OPNsense lädt jede
Handler-Datei in `/usr/local/opnsense/scripts/unbound/blocklists/`;
Bergfried liefert `bergfried_bl.py`, das die kompilierten Policies aus
`/var/db/bergfried/dns_policies.json` liest. Unbound und der DNSBL bleiben
unverändert, die Policies erscheinen neben den eigenen Blocklisten von
OPNsense und im Reporting von Unbound.

Regeln:

- Nur **Outbound**-Policies wirken per DNS (Clients lösen Namen auf).
- `block` → Antwort 0.0.0.0, `reject` → NXDOMAIN.
- `pass`-Policies und die **erlaubten Domains** werden zu Ausnahmen für alle
  Bergfried-DNS-Policies.
- Das *lokale Netz* wird in Quellnetze übersetzt: Netz/Host direkt,
  Interface-Netz (`lan`, auch per DHCP), Interface-Adresse (`lanip`) oder
  Firewall-Alias (Inhalt der pf-Tabelle).
- Pro Domain wählt der DNSBL die Policy mit dem **kleinsten passenden
  Quellnetz** – nicht die Bergfried-Sequenz.

### DNS-Topologien

| Situation | Verhalten |
|---|---|
| Clients fragen Unbound direkt | Policies pro Netz/Client |
| DNS-Forwarder (AdGuard Home, Windows-DNS) fragt Unbound | Unbound sieht nur den Forwarder. Policies für „any“ wirken für alle; für Netze, die den Forwarder nicht enthalten, warnt die Policy-Liste („clients behind DNS forwarder … not covered“). Forwarder unter *Settings ▸ DNS forwarders* eintragen. |
| Clients nutzen einen fremden DNS | DNS-Schicht wirkungslos; Apps und Objekt-Domains greift die TLS/QUIC-Schicht (Suricata); geplant: „DNS erzwingen“ |

Große Listen bleiben als Datei auf der Platte (`Resolution.domain_files`)
und werden erst vom Handler gestreamt. Achtung: Der DNSBL hält alle Domains
im Speicher; „Adult“ (≈4,6 Mio. Domains) braucht entsprechend RAM.

## Werbefilter

Der Reiter *Ad blocking* pflegt eine normale Policy „Ad blocking“
(`origin = adblock`) mit der gewählten HaGeZi-Stufe und Extras sowie die
gemeinsame Liste erlaubter Domains. Die Policy bleibt in der Policy-Liste
sichtbar und kann dort auch bearbeitet werden.

## TLS/QUIC-Schicht (Suricata)

Einstellung *TLS/QUIC layer (Suricata)*. Bergfried schreibt Regeln auf den
Servernamen (SNI) von TLS- und QUIC-Verbindungen nach
`/usr/local/etc/suricata/rules/bergfried.rules`. Die Intrusion Detection von
OPNsense installiert die Datei wie jeden lokalen Regelsatz
(`configctl ids reload`, Suricata lädt per USR2 neu); die Regeln erscheinen
dort und können wie andere Regeln angesehen werden.

- Nur Outbound-Policies mit Domains aus Objekten und Anwendungen (Listen mit
  `sni`-Kennung); Werbe- und Kategorielisten bleiben bei der DNS-Schicht.
- `block` → `drop`, `reject` → `reject`; Quellnetz wie bei der DNS-Schicht.
- Erlaubte Domains und Pass-Policies werden zu `pass`-Regeln.
- `*.example.com` → `tls.sni; dotprefix; content:".example.com"; endswith;`
- Stabile SIDs (3.000.000.000 + Hash), damit Einstellungen in der IDS-GUI
  erhalten bleiben. Obergrenze 40.000 Regeln.
- Voraussetzung: Intrusion Detection aktiv, **IPS-Modus (netmap)** auf den
  internen Interfaces. Sonst warnt die Policy-Liste (IDS-Modus loggt nur,
  fehlende Interfaces, Divert-Modus).
- Die CI lädt die erzeugten Regeln in ein echtes Suricata (`suricata -T`).

Grenze: Mit ECH ist der echte Servername verschlüsselt; dagegen hilft die
geplante QUIC/ECH/DoH-Kontrolle.

## Verschlüsseltes DNS (os-bergfried-encdns)

*Services ▸ Unbound DNS ▸ Encrypted DNS (DoT/DoH/DoQ)*. Unbound in OPNsense
(1.26, mit nghttp2) könnte DoT und DoH selbst, aber kein DoQ. dnsdist aus den
OPNsense-Ports (2.1, mit DoQ, DoH3, DoH, DoT) nimmt deshalb alle drei
Protokolle an und reicht jede Anfrage an Unbound weiter:

```
Client ──DoT 853/tcp──┐
Client ──DoH 4443/tcp─┤                      PROXY v2 (Client-IP)
Client ──DoH3 4443/udp┼──▶ dnsdist ───────────────────────────▶ Unbound 127.0.0.1:5354
Client ──DoQ 853/udp──┘
```

- Unbound lauscht zusätzlich auf `127.0.0.1@5354` mit `proxy-protocol-port`
  (Datei in `/usr/local/etc/unbound.opnsense.d/`, offizieller Weg für
  Zusatzoptionen). So sieht Unbound die **echte Client-IP**: Zugriffslisten,
  DNSBL, Bergfried-Policies und Statistik gelten wie bei normalem DNS.
  Ohne PROXY-Header beantwortet dieser Port nichts.
- Zertifikat aus *System ▸ Trust*; nach einer Erneuerung (ACME) erneut
  *Apply*.
- Freigaberegeln für die aktiven Ports auf den gewählten Interfaces legt das
  Plugin selbst an (Priorität 140000).
- Vor dem Start prüft *Apply* die Konfiguration mit `dnsdist --check-config`.
- Getestet: Konfiguration mit dnsdist 1.8 (`--check-config`, ohne DoQ/DoH3),
  Ende-zu-Ende DoT und DoH über dnsdist zu Unbound mit PROXY-Protokoll – Unbound
  protokolliert die Absenderadresse des Clients.

## Dashboard

*Reporting ▸ Bergfried* (auch *Firewall ▸ Bergfried ▸ Dashboard*) und das
Lobby-Widget „Bergfried“ zeigen:

- DNS-Anfragen, blockierte Anfragen, davon durch Bergfried, aktive Clients
- Verlauf (erlaubt/blockiert) für 1 Stunde, 24 Stunden oder 7 Tage
- Top blockierte Domains mit **Allow**-Knopf (trägt die Domain in die
  erlaubten Domains ein und wendet sofort an)
- Top Clients mit Hostnamen
- pro Policy: Schichten, Einträge, DNS-Blocks, Firewall-Pakete (pf-Zähler seit
  dem letzten Filter-Reload)
- Länderkarte der geblockten Verbindungen, wenn os-geoblock installiert ist

Datenquellen: das Abfrage-Log von Unbound (`/var/unbound/data/unbound.duckdb`,
schreibgeschützt über denselben Helfer wie die OPNsense-Statistik; OPNsense
hält es 7 Tage) und `pfctl -vsr`. Kommt der Großteil der Anfragen von einer
Adresse, schlägt das Dashboard vor, sie als DNS-Forwarder einzutragen.

## Applications

Der Reiter *Applications* zeigt alle Anwendungen des Katalogs als Kacheln,
nach Kategorie gruppiert. Ein Klick sperrt oder erlaubt; gespeichert wird mit
**Apply** als normale Policy „Blocked applications“ (`origin = apps`).

Der Katalog wird mit `tools/gen_apps.py` aus v2fly/domain-list-community
erzeugt und mit dem Paket ausgeliefert (`data/bergfried/apps/<key>.txt`,
`*.domain` = inkl. Subdomains). Der Generator lässt Domains gemeinsamer
Infrastruktur weg und meldet Domains, die mehrere Apps teilen; ein Test
stellt sicher, dass keine solche Domain in den Daten landet.

Durchsetzung heute: DNS-Schicht. Geplant: TLS-SNI/QUIC über Suricata, damit
Apps auch bei fremdem oder verschlüsseltem DNS erkannt werden.

## Listen-Downloads

Für Kategorien und Werbelisten gelten dieselben Regeln wie bei GeoBlock:
nur genutzte Listen, höchstens alle 24 Stunden, nach Fehlern frühestens nach
einer Stunde erneut, mit `If-Modified-Since`. Jede Firewall lädt selbst.
Ändert sich eine Liste, lädt der stündliche Lauf den DNSBL neu.

## Dateien zur Laufzeit

| Pfad | Inhalt |
|---|---|
| `/usr/local/etc/bergfried/policy.json` | gerenderte Policy (Template) |
| `/var/db/bergfried/pf_rules.json` | kompilierte pf-Regeln |
| `/var/db/bergfried/tables/*.txt` | aufgelöste Netze pro Policy |
| `/var/db/bergfried/tables/*.pf` | von pf geladene Tabellen (Netze + negierte eigene Netze) |
| `/var/db/bergfried/exclude.txt` | eigene Netze und Gateways (beim Filter-Reload geschrieben) |
| `/var/db/bergfried/status.json` | letzter Compiler-Lauf |
| `/var/db/bergfried/catalog/*.json` | Laufzeit-Kataloge der Provider |
| `/var/db/bergfried/dns_policies.json` | kompilierte DNS-Policies für `bergfried_bl.py` |
| `/var/db/bergfried/lists/<prefix>/` | heruntergeladene Listen (Kategorien, Werbung) |

## Abläufe

- **Apply** (GUI): Template rendern → `configctl bergfried compile` →
  `configctl filter reload` → bei geänderten DNS-Policies
  `configctl unbound dnsbl`.
- **Stündlich** (Cron, Minute 17): `configctl bergfried update` – Provider
  aktualisieren, neu kompilieren, Tabelleninhalte live mit
  `pfctl -T replace` tauschen (kein Filter-Reload nötig).

## Grundsätze für weitere Plugins

- Neue Funktionen hängen sich in bestehende Menüs, nicht in neue Hauptmenüs.
- Jede Funktion ist über die API erreichbar.
- Engines im Datenpfad: höchstens **eine** Inline-Engine (Suricata). Ein
  späterer nDPI-Daemon schaut passiv mit und setzt über pf-Tabellen durch.
- Lizenz BSD-2-Clause, wie OPNsense.
