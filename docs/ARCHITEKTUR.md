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
        ┌─────────────────────────────────────────────────────┐
        │ Setup assistant  Policies  Security policies        │
        │ Applications  Ad blocking  DNS enforcement          │
        │ Threat protection  Objects  Settings       [Apply]  │
        └───────────────┬─────────────────────────────────────┘
                        │ config.xml  (//OPNsense/Bergfried, //OPNsense/Bergfried*)
                        ▼
            Template OPNsense/Bergfried/policy.json
                        │
                        ▼
        ┌──────────── Compiler (bergfried.py) ────────────────┐
        │  Quellen: wer ist wo angemeldet?                     │
        │   user:/group:  (os-bergfried-identity)              │
        │  Providers lösen Selektoren auf:                     │
        │   custom: country: category: ads: bypass: threat:    │
        │   app: dpi: dpicat: misp:                            │
        │  ⇒ Resolution = Netze + Domains + Protokolle         │
        │                                                      │
        │  Backends übersetzen in die Engines:                 │
        │   pf       Tabellen + Filterregeln                   │
        │   dns      Domains über DNSBL/Unbound                │
        │   sni      TLS/QUIC-Servernamen über Suricata        │
        │   ips      Regelprofile über Suricata                │
        │   dpi      Protokolle über bergfried-dpid (Plugin)   │
        │   url      Adressen über bergfried-icapd (Plugin)    │
        │   inspection  IPS im entschlüsselten Verkehr (Plugin)│
        │  dazu: DNS-Erzwingung, SafeSearch, gelernte          │
        │  Adressen (Routing), Bedrohungsschutz, Zeitpläne     │
        └──────────────────────────────────────────────────────┘
                        │
                        ▼
      bergfried_firewall() registriert Regeln + Tabellen
      bei jedem Filter-Reload

  daneben, eigene Seiten unter Firewall ▸ Bergfried:
   Dashboard, Events, Users (identity), Deep packet inspection,
   TLS inspection (steuert os-squid), HTML filter, YARA, MISP;
   Services ▸ Unbound ▸ Encrypted DNS
```

### Wer setzt durch, und wann?

| Schicht | Arbeitsweise | Was passiert vor der Entscheidung | Bei Ausfall |
|---|---|---|---|
| pf | im Datenpfad | nichts | – |
| DNS (Unbound) | Antwort auf die Anfrage | nichts, die Verbindung entsteht nicht | kein DNS |
| TLS/QUIC, IPS (Suricata, netmap) | im Datenpfad (nur IPS-Modus) | Verbindungsaufbau; der Servername steht in den ersten Paketen des Clients | siehe OPNsense, *Intrusion Detection* |
| DPI (`bergfried-dpid`) | Kopie der Pakete, sperrt über pf-Tabelle | die ersten Pakete (bis zu 32) gehen durch | Verkehr läuft weiter |
| DPI im Datenpfad (wählbar) | ipfw divert, verwirft die Verbindung | dieselben Pakete bis zur Erkennung, das erkennende nicht mehr | Verkehr läuft weiter, pro Netz wählbar: gesperrt |
| TLS-Inspection (Squid), Malware, URL-Regeln | Proxy | nichts, Dateien werden erst nach der Prüfung ausgeliefert | für jeden Schutz wählbar (Feld `fail_closed`); Vorgabe: Entschlüsselung und Malware sperren, URL-Regeln lassen durch |
| Web Application Firewall | Proxy vor eigenen Webservern | ab der ersten Anfrage; Uploads nur bis zur Grenze, Antworten nicht | wählbar: nicht erreichbar oder ungeprüft |
| IPS im entschlüsselten Verkehr | Klartext läuft durch Suricata, weiter geht nur Freigegebenes | ab dem ersten Paket | wählbar: sperren oder durchlassen |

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
| `users` | nur für angemeldete Benutzer und Gruppen (`user:`, `group:`), braucht os-bergfried-identity |
| `schedule` | Zeitplan aus *Firewall ▸ Schedules* |
| `gateway`, `shaper_up`, `shaper_down` | nur `pass`: Weg und Bandbreite |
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

Für eine Gruppe von Clients mit vielen Anwendungen gibt es *Security policies* (unten):
eine Aktion pro Anwendung, dazu IPS-Profil, SafeSearch und URL-Regeln.

## Selektoren

Ein Selektor ist ein String `<prefix>:<key>`:

| Prefix | Herkunft | Seit Version |
|---|---|---|
| `custom` | Objekte unter *Firewall ▸ Bergfried ▸ Objects* | v0.1 |
| `country` | os-geoblock (Daten von GeoBlock, kein eigener Download) | v0.2 |
| `app` | os-bergfried-appcontrol: 217 Anwendungen, Daten aus v2fly/domain-list-community (MIT), ohne gemeinsame Infrastruktur (AWS, CDNs, Google-/Microsoft-Basisdomains) | v0.6 |
| `category` | os-bergfried-webfilter: UT1-Kategorien (CC BY-SA 4.0) | v0.4 |
| `ads` | os-bergfried-webfilter: HaGeZi-Listen (GPL-3.0), `light` … `ultimate`, `popupads`, `fake`, `tif` | v0.4 |
| `threat` | os-bergfried-webfilter: Bedrohungslisten (`c2`, `drop`, `compromised`, `malware`) | v0.12 |
| `bypass` | os-bergfried-webfilter: Dienste zum Umgehen des eigenen DNS (`doh`, `vpn-proxy`; HaGeZi, DoH-IP-blocklists) | v0.9 |
| `enforce` | Core, intern: Canary-Domains der DNS-Erzwingung | v0.9 |
| `dpi` | os-bergfried-dpi: Protokolle, die nDPI erkennt (`dpi:bittorrent`, `dpi:wireguard` …) | v0.8 |
| `dpicat` | os-bergfried-dpi: Protokoll-Kategorien von nDPI (`dpicat:vpn`, `dpicat:download` …) | v0.8 |
| `misp` | os-bergfried-misp: Indikatoren vom eigenen MISP-Server (`misp:ip`, `misp:all`) | v0.20 |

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
(Netze, Domains, Protokolle) und schreibt die Konfiguration seiner Engine. Es
meldet pro Policy Einträge und Warnungen zurück; die GUI zeigt beides in der
Spalte „Entries“. Was ein Backend nicht durchsetzen kann (z. B. Domains ohne
DNS-Backend), erscheint dort als Warnung, nie stillschweigend.

pf, DNS und TLS/QUIC gehören zum Core. Weitere Plugins legen ein Modul nach
`lib/backends/<name>.py`:

```python
EXTRA = True

class Backend:
    name = 'dpi'

    def compile(self, policy, resolutions, resolver, state_dir):
        """-> ({policy uuid: {'entries': int, 'warnings': []}}, changed)"""
```

Ein Backend, dessen Ergebnis sich geändert hat, erscheint in der Ausgabe von
`configctl bergfried compile` als `<name> changed`. Einstellungen eigener
Modelle (`//OPNsense/Bergfried<Name>`) rendert das Bergfried-Template unter
`extensions` mit; sie stehen dem Backend als `policy['extensions']` zur
Verfügung, ohne eigenes Template.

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
| Clients nutzen einen fremden DNS | DNS-Schicht wirkungslos; Apps und Objekt-Domains greift die TLS/QUIC-Schicht (Suricata). Abhilfe: „DNS erzwingen“ leitet auf Unbound um |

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
Servernamen (SNI) von TLS- und QUIC-Verbindungen, ab 0.79 auch auf den Host von HTTP-Aufrufen, nach
`/usr/local/etc/suricata/rules/bergfried.rules`. Die Intrusion Detection von
OPNsense installiert die Datei wie jeden lokalen Regelsatz
(`configctl ids reload`, Suricata lädt per USR2 neu); die Regeln erscheinen
dort und können wie andere Regeln angesehen werden.

- Nur Outbound-Policies mit Domains. Große Listen werden Suricata-Datasets.
- `block` → `drop`, `reject` → `reject`; Quellnetz wie bei der DNS-Schicht.
- Erlaubte Domains und Pass-Policies werden aus den Sperrregeln herausgerechnet (`_areas`, `_but`): andere Adressen in der Quelle,
  verneinte Namen im Inhalt. `pass`-Regeln gibt es nicht mehr, denn sie beenden in Suricata auch die Prüfung durch das IPS.
- `*.example.com` → `tls.sni; pcrexform:"^(.+?)\.?$"; dotprefix; content:".example.com"; endswith;`, dasselbe für `quic.sni` und
  `http.host`. `pcrexform` entfernt einen Punkt am Ende: `www.example.com.` ist derselbe Name, und Webserver antworten darauf.
- Stabile SIDs (3.000.000.000 + Hash), damit Einstellungen in der IDS-GUI
  erhalten bleiben. Obergrenze 40.000 Regeln.
- Voraussetzung: Intrusion Detection aktiv, **IPS-Modus (netmap)** auf den
  internen Interfaces. Sonst warnt die Policy-Liste (IDS-Modus loggt nur,
  fehlende Interfaces, Divert-Modus).
- `bergfried.py suricata` (nach jedem Apply und im stündlichen Lauf) legt `/usr/local/etc/suricata/conf.d/bergfried-quic.yaml` an (QUIC auf 80, 443 und 1024 bis 65535) und startet Suricata
  dafür einmal neu, wenn es vor der Einstellung gestartet wurde und nicht gerade erst startet. `bergfried.yaml` daneben gehört `lib/ips.py` (Socket). Die Datei bleibt auch nach dem Entfernen des Plugins: `suricata.yaml` nennt sie, ohne sie startet Suricata nicht.
- Die CI lädt die erzeugten Regeln in ein echtes Suricata (`suricata -T`).

Grenze: Mit ECH ist der echte Servername verschlüsselt. Dagegen hilft die
DNS-Erzwingung mit ECH-Filter (os-bergfried-dnsdist): ohne HTTPS-Records kein
ECH. Ohne oder mit falschem Servernamen (*domain fronting*) hilft nur die Entschlüsselung: Ab `os-bergfried-htmlfilter` 0.28
stehen die gesperrten Namen (bis 5.000 pro Policy) und die Ausnahmen auch in `url_rules.json` (`names`, `allowed`), und `bergfried-icapd` prüft damit den Host jeder Anfrage.

`tools/evade.py` misst das: 23 Arten, eine gesperrte Anwendung über IPv4 und IPv6 trotzdem zu erreichen, und sieben Wege an fremdes DNS,
erst ohne Schutz (geht der Weg überhaupt?), dann mit IPS und mit Entschlüsselung. Dieselben Wege zu einem erlaubten Namen müssen frei bleiben.

## Bedrohungsschutz (lib/threat.py)

Zwei virtuelle Policies aus `//OPNsense/Bergfried/threat` (wie DNS-Erzwingung,
nicht im Grid, aber im Dashboard und im Ereignis-Log):
`bergfried-threat-in` (eingehend auf WAN: `threat:drop`, `threat:compromised`,
`threat:c2`) und `bergfried-threat-out` (ausgehend: `threat:c2`, `threat:drop`,
`threat:malware`). Der Provider `threat` (os-bergfried-webfilter) liefert
Adressen für pf und Domains (mit `sni`) für DNS und TLS/QUIC.

## Ereignis-Log (lib/events.py) und Quarantäne (lib/quarantine.py)

```
cron jede Minute: configctl bergfried collect
  Quellen (nur Neues seit dem letzten Lauf, Position pro Datei):
    /var/log/filter/latest.log   filterlog, Label = Tabellenname -> Policy
    Unbound duckdb               blockierte Anfragen mit Blocklist "Bergfried: …"
    /var/log/suricata/eve.json   Alarme; SID ≥ 3e9 = TLS/QUIC-Schicht, sonst IPS
    dpi_events.jsonl             Sperren von bergfried-dpid
    /var/log/cicap/latest.log    "VIRUS DETECTED: …" von c-icap
  + Benutzer aus identity/sessions.json
  -> Quarantäne (Auslöser prüfen, Tabelle bergfried_quarantine, pfctl -k)
  -> events.db (SQLite, Aufbewahrung), syslog "bergfried" (key=value)
```

Alle Bergfried-Filterregeln tragen ihren Tabellennamen als pf-Label
(`registerFilterRule` mit `label`), so ordnet der Collector Log-Zeilen
eindeutig zu; feste Labels: `bergfried_enf_dot/doh/quic/ports`, `bergfried_tls_quic`,
`bergfried_quarantine`. Die GUI liest `events.db` direkt (PHP SQLite3,
nur lesend).

Quarantäne: Regeln Priorität 147000 auf den gewählten Schnittstellen – DNS zur
Firewall erlaubt, alles andere von `<bergfried_quarantine>` blockiert.
Nur Adressen aus den Netzen dieser Schnittstellen, nie Adressen der Firewall
oder Ausnahmen.

## Selbsttest (lib/selftest.py)

Vergleicht Erzeugtes mit dem Laufenden: `pf_rules.json` gegen `pfctl -sT/-sr`,
`enforce.json` gegen `pfctl -sn`, `dns_policies.json` gegen die
Unbound-Blockliste, Prozesse (unbound, suricata, bergfried-dpid, squid,
verschlüsseltes DNS), Listen-Metadaten, Alter des Collectors, Cron, Agenten.

## Benutzer und Gruppen (lib/sources, os-bergfried-identity)

Policy-Feld `users` (`user:<name>`, `group:<name>`). Der Compiler fragt die
Quellen (`lib/sources/<name>.py`, Klasse `Source` mit `prefixes` und
`resolve(entries) -> (adressen, warnungen)`) und ersetzt das lokale Netz der
Policy durch die Adressen der angemeldeten Benutzer (geschnitten mit dem
lokalen Netz):

* pf: Quell-Tabelle `bergfried_u_<hash>` (`source_tables` in
  `pf_rules.json`, registriert von `bergfried_firewall()`); An- und
  Abmeldungen ersetzen nur den Tabelleninhalt (`pfctl -T replace`).
* DNS, TLS/QUIC, DPI: über den Resolver (`resolver.static`); ist niemand
  angemeldet, stehen dort `0.0.0.0/32, ::/128` – die Regeln bleiben, treffen
  aber niemanden (nie „alle“).

os-bergfried-identity:

```
Agent (DC) --HTTPS--> /api/bergfried/identity/ingest --> spool/*.json
   configd "bergfried_identity process" (sofort, und jede Minute per Cron)
      -> sessions.json (Adresse -> Benutzer, neueste Anmeldung gewinnt, Timeout)
      -> Fingerabdruck der für Policies relevanten Adressen geändert?
         -> configctl bergfried identity (höchstens alle 30 s)
            -> kompilieren, pf-Tabellen live, DNSBL/Suricata nur bei Änderung
   configd "bergfried_identity groups" (alle n Minuten, PHP/LDAP)
      -> groups.json (Mitglieder inkl. verschachtelter Gruppen über
         LDAP_MATCHING_RULE_IN_CHAIN; andere Verzeichnisse: direkte Mitglieder)
```

## Gateway, Bandbreite und gelernte Adressen (lib/learn.py)

Policy-Felder `gateway`, `shaper_up`, `shaper_down` (nur Pass, Outbound) werden
zu `gateway`, `shaper1`, `shaper2` der pf-Regel; route-to und dummynet erzeugt
OPNsense. `lib/config.steering()` ist die einzige Stelle für diese Zuordnung,
auch für das DPI-Backend.

```
Compiler -> learn.json {policy: [namen]}          nur Pass-Policies
cron jede Minute: configctl bergfried learn (alle 10 s ein Durchlauf)
   unbound-control dump_cache -> A/AAAA/CNAME bis END_RRSET_CACHE
   -> learned.json {policy: {adresse: zuletzt gesehen}}, 24 h
   -> tables/<tabelle>.txt = .static + gelernte -> pfctl -T replace
```

`Resolution.steer` (Datei `apps/<key>.steer`) hält Netze, die sich mehrere
Dienste teilen. Sie gelten nur in lernenden Policies, nie zum Sperren.

`bergfried-dpid` kennt neben `rule` (sperren) die Zeilen `watch` (nur Ereignis),
`steer` und `steer-log` (Adresse in die Tabelle, Verbindung bleibt).

## Security policies (lib/apppolicy.py)

`security.policy.entries` ist eine Liste `selektor=aktion`. `expand()` macht aus
jeder Zeile eine virtuelle Policy mit fester UUID; alle Schichten arbeiten danach
wie gewohnt. Reihenfolge: `sequence`, dann Zeile.

* `allow` landet als Ausnahme mit Quellnetz in der DNSBL von Unbound und als
  Ausnahmen in den Sperrregeln von Suricata, nur für die Clients der Policy;
  das IPS prüft erlaubte Anwendungen weiter.
* `limit` braucht Pipes. `ShaperPipes.php` legt sie bei Apply im Modell des
  Traffic Shapers an (`origin` „Bergfried“) und entfernt unbenutzte.

## IPS-Profile (lib/ips.py)

```
ET Open (Archiv, höchstens 1x/24 h) -> Regeln des Profils
   -> $HOME_NET = Netze der Policy, SID = 1000000000 + Gruppe * 10000000 + SID
   -> /usr/local/etc/suricata/rules/bergfried-ips.rules
```

`drop` wird, was die Autoren als schwer einstufen; der Rest bleibt `alert`.
Policies mit gleichem Profil teilen sich eine Kopie. Überschneiden sich Netze,
gilt die erste Policy.

Benutzer: Die Regeln einer Policy mit Benutzern enden mit `ip.src` bzw. `ip.dst` und
`dataset:isset,bfips_<gruppe>`, die Regeln der übrigen Policies mit
`dataset:isnotset,bfips_taken`. Die Adressen stehen in
`/usr/local/etc/suricata/bergfried/ips-*.lst`. Eine Anmeldung ändert Datei und
laufendes Suricata (`dataset-add`/`dataset-remove` über
`/var/run/bergfried-suricata.socket`, eingeschaltet in `conf.d/bergfried.yaml`);
antwortet der Socket nicht, folgt `ids reload`. IPv4-Adressen stehen dort in der
internen Schreibweise von Suricata (vier Byte am Anfang einer IPv6-Adresse,
`192.168.1.7` → `c0a8:107::`); nur die nehmen Suricata 7 und 8 überall an.
`conf.d/bergfried.yaml` wird nie gelöscht, weil `suricata.yaml` sie einbindet.

## Einrichtung (Assistent, TlsSetup)

Der Assistent (`assistant.volt`) hat keine eigene Logik auf dem Server: Er ruft
nacheinander dieselben API-Endpunkte auf wie die einzelnen Seiten, dazu
`/api/ids` für Suricata. `topics` nennt die Seiten je Thema, `plans` die Schritte,
`profiles` und `kinds` die Empfehlungen. `BergfriedSetupStatus` zeigt den Hinweis in
OPNsense, solange Bergfried ausgeschaltet ist. `os-bergfried-suite` hat nur
Abhängigkeiten. Ein Fehler in einem Schritt hält die übrigen nicht auf.

`TlsSetup::proxy()` schreibt in die Modelle von os-squid (transparent, SSL-Bump, CA),
`TlsSetup::malware()` läuft im Hintergrund: Signaturen, clamd, c-icap, zuletzt ICAP in
Squid. Startet Squid nicht, wird die Änderung zurückgenommen. Der Test läuft mit den
Originalmodellen von OPNsense und den Plugins.

Die Gruppen OpenVPN und WireGuard haben keine eigene Adresse. Ihre Netze stehen in den
Einstellungen der Tunnel (Template) oder kommen von `ifconfig -g`.

## SafeSearch (lib/safesearch.py)

`safesearch.json` nennt Suchmaschinen und ihre gefilterten Server. Je Stufe entsteht
eine View (`view-first`, `local-zone … redirect`, CNAME), `access-control-view` ordnet
die Netze zu. Die Datei endet mit `server:`, damit danach eingebundene Dateien im
richtigen Abschnitt landen. `bergfried safesearch` kopiert sie nach
`unbound.opnsense.d`, startet Unbound neu und nimmt sie bei einem Fehler zurück.

## URL-Regeln (os-bergfried-htmlfilter)

`lib/backends/url.py` schreibt `/var/db/bergfried-htmlfilter/url_rules.json`,
`bergfried-icapd` liest sie bei Änderung neu (alle 5 Sekunden). Die Client-Adresse
liefert Squid mit `adaptation_send_client_ip`. Adressen werden vor dem Vergleich
vereinheitlicht (`%61`, `//`, Groß-/Kleinschreibung). Sperren gehen nach
`stats/url_events.jsonl` und von dort ins Ereignis-Log (Schicht `url`).

## App-Übersicht (lib/apps.py)

Ordnet das Abfrage-Log von Unbound dem App-Katalog zu. `broad` in
`catalog/app.json` markiert Namen, die zu viele Dienste umfassen.

## Web Application Firewall (os-bergfried-waf)

    Internet ─ pf (rdr) ─ bergfried-wafd ─ Reverse Proxy oder Webserver
                            └ Coraza + OWASP Core Rule Set

* **Umleitung:** `rdr` von 443 und 80 der öffentlichen Adresse nach 127.0.0.1:18443 und 18080, Priorität 250. Portweiterleitungen
  des Administrators stehen bei 600 und greifen wieder, sobald die Umleitung fehlt. Die Regel, die den Verkehr
  erlaubt, steht hinter allen Regeln des Administrators (500000): Was er sperrt, bleibt gesperrt.
* **Schlüssel:** `waf.py` liest sie aus `config.xml` und schreibt `/var/db/bergfried-waf/wafd.json` (nur root). Der Dienst liest die
  Datei als root und wird dann `nobody`. Neue Einstellungen bedeuten deshalb einen Neustart; vorher
  probiert `-check`, ob sie laden. Erneuerte Zertifikate findet stündlich `waf.py renew`.
* **Weitergabe:** Verbunden wird immer mit dem eingetragenen Server, gefragt wird nach dem Namen, den der Client nannte (auch
  im SNI). `X-Forwarded-For`, `X-Real-IP` und Verwandte setzt der Dienst neu, Angaben des Clients fallen weg.
* **Regeln:** Schwellen des Core Rule Set, dazu die Methoden von WebDAV und Inhaltstypen, die gängige Anwendungen
  senden (Dateien, Git, Container-Images). `test_ordinary_requests` hält das fest.
* **Ereignisse:** `events.jsonl`, Schicht `waf`, ohne Query-String, weil darin Kennwörter stehen können.
* **Überwachung:** Jede Minute muss jede Seite einen Testangriff erkennen (`bergfried-check.invalid`, nur von 127.0.0.1).

Tests: `tests/test_waf.py` mit dem echten Dienst, `tools/test-waf-freebsd.sh` auf FreeBSD mit pf. Ohne Coraza baut
`go build -tags nowaf` einen Ersatz, mit dem sich alles rundherum testen lässt.

### Anmeldung davor (contrib/auth.go)

OpenID Connect mit der Standardbibliothek von Go: Authorization Code mit PKCE und Client-Secret, Prüfung des ID-Tokens gegen die
Schlüssel des Anbieters (RS256, ES256; `iss`, `aud`, `nonce`, Zeiten). Die Sitzung steht verschlüsselt (AES-GCM) im Cookie
`__Host-bergfried`, gebunden an den Hostnamen und an die Liste der Erlaubten: Ändert sich die Liste, ist sie ungültig. Der Dienst
merkt sich nichts. Pfade unter `/.bergfried/` gehören ihm.

* Die Anmeldung kommt vor den Regeln: Unangemeldete erreichen weder Coraza noch den Webserver.
* Kopfzeilen mit Benutzernamen (`Remote-User` …) und eigene Cookies werden aus jeder Anfrage entfernt, bevor sie weitergeht.
* `waf.py` übersetzt Gruppennamen beim Anwenden in Objekt-IDs. Eine unbekannte Gruppe lässt niemanden hinein, nie alle.
* Offene Pfade gelten nur, wenn kein Server sie anders lesen kann (kein `..`, `;`, `%2f`, `//`).
* Die Anmeldeseite schreibt `logons.jsonl`; `identity.py process` übernimmt die Einträge wie die eines Agenten, nur für
  private Adressen.

## YARA (os-bergfried-yara)

`yara.py` zerlegt die Sammlung nach Quellen, prüft deren Lizenz und zerlegt in
einzelne Regeln. Module, Verweise auf andere Regeln, `private` und `global`
fallen heraus. Den Rest lädt `clamscan -d` probeweise; bei einer Meldung wird
halbiert, bis die störenden Regeln gefunden sind. Nötig, weil eine defekte Regel
in ClamAV auch die folgende unwirksam machen kann. Danach Probe gegen die
Programme der Firewall. Ergebnis: `/var/db/clamav/bergfried-yara.yar` und
`bergfried-yara-own.yar`, dann `clamdscan --reload`. Neu gebaut wird nur bei
geänderter Sammlung, ClamAV-Version oder Ausnahmeliste.

## HTML-Filter (os-bergfried-htmlfilter)

### Gefälschte Anmeldeseiten (contrib/src/phishing.rs)

`brands.json` nennt Marken mit Titelwörtern, typischen Teilen von Servernamen und echten Domains, dazu Anbieter von kostenlosem Webspace. `Catalog::judge` zählt Punkte: Marke im Titel (40, mit
weiteren Wörtern 15), Symbol von der Marke geladen (30), Bild der Marke (15), Markenname im fremden Servernamen (35), kostenloser Webspace (25), nackte Adresse (20), Telegram-Chat (40), Feld für ein Geheimnis (30).
Ab 70 gilt die Seite als Fälschung, ab 85 bei Marken, deren Software auch andere betreiben (`hosted`: Outlook im Web, Sparkassen). `common` heißt: auch ein gewöhnliches Wort, dann zählt nur ein Titel ohne weitere Wörter.

* Verdächtiger Server (`suspicious`) oder Marke im Titel: Die Seite wird bis zu 1 MB zurückgehalten und dann beurteilt. Alle anderen laufen sofort durch und werden mitgelesen.
* Fehlt nur das Feld, bekommt die Seite `…-form.js`. Skript und Filter erkennen Felder nach derselben Tabelle (`SECRETS`), ein Test vergleicht beide mit Node. Es meldet `POST /.bergfried-<token>/form`; der Dienst kennt die Seite schon und lässt sie mit 205 neu laden. Eine Seite kann so nur sich selbst beschuldigen.
* `Memory` merkt sich Fälschungen 24 Stunden: bei verdächtigen Servern ganz, sonst nur den Ordner, denn die Seite kann auf einem gehackten Server liegen. Weitere Anfragen dorthin, auch abgeschickte Formulare, enden bei der Warnung.
* „Trotzdem öffnen“ braucht den Schlüssel aus der Warnseite und eine Navigation im Hauptfenster (`Sec-Fetch-Dest: document`), gilt pro Gerät und Server 24 Stunden.

```
Client -> Squid (SSL-Bump) -REQMOD-> bergfried-icapd: Werbung? 403
                                     /.bergfried-<token>/<version>.css? Stylesheet
          Squid <- Server  -RESPMOD-> [c-icap/ClamAV] -> bergfried-icapd: <link> einfügen
```

`pre-auth/31-bergfried-htmlfilter.conf` ergänzt Squid; sind im Squid-Plugin
ICAP-Dienste eingetragen, bildet sie Ketten (`adaptation_service_chain`).
Das Stylesheet liegt unter dem Namen der Seite selbst, deshalb genügt eine
Ergänzung von `style-src` in der CSP. HTML wird im Durchfluss geändert; bis
zur Einfügestelle bleibt das Original erhalten, Unerwartetes geht unverändert
durch. Listen und Einstellungen liest der Dienst bei Änderung neu ein.

* Für wen: `clients` und `clients_exempt` (leer: alle entschlüsselten). URL-Regeln haben eigene
  Netze, IPS und Malware-Prüfung laufen weiter. Squid speichert HTML-Seiten dieser Quellen nicht
  zwischen, sonst bekäme ein Gerät die Seite eines anderen.
* Altersfrage (`age_answers`, Standard aus): `age.js` klickt nur, wenn neben der bejahenden eine verneinende Schaltfläche steht und der
  Text darum nach dem Alter fragt; nie bei Ausweis, Konto, Geburtsdatum oder Links zu anderen Seiten. Modell, `htmlfilter.py` und
  `Rules::adult` verlangen jeweils `age_ack` bzw. eine nicht leere Liste einzelner Geräte; der Dienst prüft den Client auch beim Abruf des Skripts.
* `user:`, `group:` und `device:` in `clients`, `clients_exempt` und `answer_clients`: Der Compiler (Backend `dlp`) schreibt
  ihre Adressen als `html:<feld>` nach `dlp_users.json`, `bergfried-icapd` liest sie nach Sekunden neu, ohne die Listen neu zu laden.
  `followed` in `icapd.json` sagt, wo Namen gewählt sind: Ist keiner davon da, gilt es für niemanden statt für alle.
* Auswahllisten: `views/OPNsense/Bergfried/choices.volt` und `lib/choices.py` (`api/bergfried/devices/choices`).
* Cookie-Fragen beantworten (`answers`, Standard aus): `answers.rs` liest aus uBlocks
  `annoyances-cookies` nur `trusted-click-element`, `(trusted-)set-cookie(-reload)` und
  `(trusted-)set-local-storage-item`. Eingefügt wird die feste, eigene Datei `answers.js` mit den
  Regeln der Seite als Daten; Code aus Listen wird nie ausgeführt. Vorhandene Antworten
  überschreibt sie nicht. Ausgeliefert unter dem Namen der Seite, die CSP wird nur dafür ergänzt.

## Cloud-Dienste (contrib/src/cloud.rs)

Derselbe ICAP-Dienst `data-request`, vor der Data Loss Prevention: `cloud.json` ordnet Servernamen (wahlweise mit Anfang des Pfads) 63 Dienste
zu, die erste passende Regel entscheidet. Hochladen heißt: POST, PUT oder PATCH mit einem Inhalt, der kein Text einer Seite ist oder ab
`min_kb` groß ist; ohne `Content-Length` gilt er als groß. Benutzer kommen als `cloud:<uuid>` über `dlp_users.json`. Die Nutzung steht pro Tag, Dienst
und Client in `cloud_usage.json` (31 Tage); nicht entschlüsselte Clients ergänzt `htmlfilter.py` aus der Statistik von Unbound.
Katalog und Auswahllisten in `Cloud.xml` müssen übereinstimmen, `test_cloud.py` prüft es.

## Sandbox (contrib/src/files.rs, sandbox.py)

ICAP-Dienst `files-response`, in der Kette nach ClamAV: kopiert Programme, Office-Dateien und Archive (am Inhalt erkannt) beim Durchlaufen nach
`/var/db/bergfried-htmlfilter/files` (nur für den Dienst und root lesbar). `sandbox.py run` (jede Minute) schickt sie per REST an CAPEv2 (`/apiv2/`), fragt
vorher nach der Prüfsumme und danach nach dem Ergebnis (höchstens acht Dateien pro Minute, CAPEv2 begrenzt Anfragen). Ab der Schwelle: Ereignis
`sandbox` für jeden Client mit der Datei, Signatur `bergfried-sandbox.hsb` für ClamAV, Auslöser für die Quarantäne. Weiterleitungen des Servers, öffentliche Dienste
und http außerhalb privater Netze werden abgelehnt.

## Data Loss Prevention (contrib/src/dlp.rs)

Eigener ICAP-Dienst `data-request` in `bergfried-icapd`, in der Kette nach dem HTML-Filter und vor dem IPS. Ein Upload wird bis
zur Grenze (`limit`) zurückgehalten, geprüft und dann unverändert weitergegeben; alle zusammen höchstens 256 MB, die eines Clients höchstens 104 MB
(`budget.rs`: erst reservieren, dann lesen; wartet bis zu 10 Sekunden). Entpackt wird nur in zwei bis vier Uploads gleichzeitig,
höchstens die Hälfte davon von einem Client. So kann kein Gerät die Prüfung der anderen verhindern.

* Der Inhalt entscheidet über das Format, nicht der Name: multipart, Formular, JSON (auch JSON in JSON), Base64, gzip, ZIP,
  Office, alte Office-Dateien (nur lesbare Zeichenketten). Entpackt wird höchstens 48 MB und vier Ebenen tief.
* PDF liest ein eigener Prozess (`bergfried-icapd -pdf`) mit Grenzen für Zeit und Speicher, unter FreeBSD in Capsicum.
* Fingerabdruck: Folgen von acht Wörtern, deren Hash durch 2^n teilbar ist, höchstens 3.000 pro Dokument.
* `htmlfilter.py` liest die Regeln aus `config.xml` und schreibt `dlp.json` nur für `nobody` lesbar: Schon die Wörter können
  vertraulich sein. Sie stehen in keinem Template und nicht in `policy.json`.
* Benutzer und Gruppen: `policy.json` enthält von den Regeln nur, für wen sie gelten. `lib/backends/dlp.py` schreibt die Adressen
  nach `dlp_users.json`, bei jeder An- und Abmeldung und auch bei ausgeschalteten Policies. Fehlt die Datei, warten Regeln für
  Benutzer, und Ausnahmen gelten nicht.

## Zentrale Verwaltung (lib/central.py, Distribution.php, remote_apply.php)

Die Zentrale (`central.py`) liest ihre Einstellungen aus `config.xml`, legt sie als Version in `/var/db/bergfried/central/versions`
ab und ruft `api/bergfried/remote/{status,check,import,confirm}` der anderen Firewalls auf. Ein gemerktes Zertifikat wird
verglichen, bevor der Schlüssel gesendet wird.

Der Empfänger entscheidet: `Distribution::PARTS` legt fest, was von außen kommen darf. Er setzt die Teile in die Konfiguration im
Speicher ein, prüft sie mit den Modellen von OPNsense und verwirft sie bei neuen Fehlern. Einträge behalten ihre UUID; beim
nächsten Mal werden genau die ersetzt, die von der Zentrale kamen. `remote_apply.php` wendet an und wartet auf `confirm`, das erst
danach gilt. Ohne Bestätigung nach 300 Sekunden kommt der vorige Stand zurück, nach einem Neustart über `collect`.

## Ausnahmen aus dem Ereignis-Log (ab 0.64)

Die Seite *Events* schickt nur die Nummer des Eintrags an `api/bergfried/events/exception/<id>`: GET sagt, welche Ausnahme es wäre, POST trägt sie ein
und wendet sie an (`EventException.php`). Namen kommen nach `general.allowlist`, Adressen nach `general.allow_addresses`, gefälschte Anmeldeseiten nach
`htmlfilter.exempt`. Eine erlaubte Adresse ist keine Pass-Regel: Sie fehlt in den Tabellen aller sperrenden Policies (gleiche und kleinere Einträge
entfallen, größere bekommen einen Eintrag `!Adresse`), die übrigen Regeln der Firewall entscheiden weiter. Der DPI-Daemon behandelt sie wie eigene Netze (`exclude`).
Das Recht *look at events … change nothing* enthält den Aufruf nicht.

## Überwachung und Ausfallverhalten (lib/health.py)

`bergfried.py collect` (cron, jede Minute) prüft nach den Ereignissen, ob jeder Schutz wirkt.
Die Prüfungen sind die des Selbsttests, dazu zwei echte Proben:

* **Virenprüfung** (`lib/icap.py`): EICAR per ICAP an den Dienst, den Squid nutzt, alle 5 Minuten.
* **IPS im entschlüsselten Verkehr**: `bergfried-icapd` zeigt der zweiten Suricata alle 5 s eine
  eigene Anfrage (192.0.2.1, `bergfried-check.invalid`). Die Regel `TEST_RULE` (gid 3302) meldet sie.
  Kommt 20 s nichts, gilt die Prüfung als ausgefallen (`Mirror::watching`).

* **DPI** (ab 0.63): `bergfried-dpid` schickt alle 30 s eine Verbindung wie von BitTorrent (192.0.2.1 nach 198.51.100.1) durch dieselbe Auswertung wie jedes Paket (`probe()`), ohne sie zu zählen
  oder zu senden. In `dpi_stats.json` stehen die Zeit des letzten Erfolgs und der Zustand jeder Schnittstelle. Als Ausfall gilt: 3 Minuten kein Erfolg, eine vorhandene Schnittstelle wird nicht
  mitgelesen, oder eine Sperrregel fehlt in `pfctl -sr`. Nicht geprüft ist, ob pf die Pakete dieser Regel wirklich verwirft. Verschwindet eine VPN-Schnittstelle, öffnet der Daemon sie wieder, sobald sie zurück ist; vorher blieb er dafür bis zum Neustart blind.

Dazu kommt das Alter der Listen (ab 0.61): Scheitert das Herunterladen, gilt eine Bedrohungsliste nach einem Tag als Ausfall, jede andere nach drei Tagen. Unabhängig davon schreibt der stündliche Lauf seine Zeit nach `lists_checked` (ab 0.63): Bleibt er 6 Stunden aus, ist auch das ein Ausfall.

Zwei Fehlschläge hintereinander sind ein Ausfall: Ereignis (`health`), Statusmeldung
(`BergfriedHealthStatus.php`), Neustart eigener Dienste (`REPAIR`, dann alle 10 Minuten).
Nach einem Start der Firewall gilt eine Schonfrist von 10 Minuten. Zustand: `/var/db/bergfried/health.json`.

### Beschädigte Dateien und volle Platte (ab 0.71)

* `lib/files.py` schreibt jede eigene Datei neben die alte, bringt sie mit `fsync` auf die Platte und benennt sie erst dann um. Ohne `fsync` kann nach einem Stromausfall der neue Name da sein und
  der Inhalt fehlen. `backup=True` legt eine zweite Kopie an (`.bak`: `pf_rules.json`, `enforce.json`, `quarantine.json`, `devices.json`). `in_place=True` überschreibt bei voller Platte die alte Datei, wenn sie
  groß genug ist: für die Quarantäne und die Zustände, bei denen der neue Inhalt wichtiger ist als Sicherheit beim Stromausfall.
* `lib/mend.py` prüft beim Start (`rc.syshook.d/early/20-bergfried`, also nach dem Erzeugen der Vorlagen und vor den Regeln) und als erster Schritt von `collect`. JSON muss lesbar sein, Tabellen dürfen nur Adressen enthalten.
  Eine Tabelle wird durch eine leere ersetzt, denn fehlt ihre Datei, lädt pf gar keine Regeln. Danach läuft `apply()`. Nach jedem Start wird einmal neu übersetzt, damit Regeln und Einstellungen zusammenpassen.
* Datenbanken prüft `PRAGMA quick_check` nur nach einem Start und wenn ein Zugriff scheitert (`check_databases`). *Belegt* und *kein Platz* (`OperationalError`) zählen nicht als beschädigt.
* `lib/space.py`: Grenzen als Anteil mit Obergrenze, damit eine kleine RAM-Disk für Logs nicht ständig warnt. Unter der unteren Grenze führt SQLite sein Journal im Speicher, und das Ereignis-Log löscht sein ältestes Fünftel.
* Grenze: Was OPNsense selbst schreibt (`config.xml`, Vorlagen, Logs), sichert Bergfried nicht ab. Eine abgeschnittene Vorlage der eigenen Dienste ersetzt es durch die letzte gute Kopie.

**Virenscan durchlassen** (`scan.rs`, ab `os-bergfried-htmlfilter` 0.27): `bypass=on` von Squid hilft nur, solange beim ICAP-Dienst niemand antwortet. Antwortet c-icap mit *500 Server error* (ClamAV fort, kein Platz), hat Squid den Inhalt schon
abgegeben und bricht ab. Ist *Malware* nicht unter `fail_closed`, geht der Scan deshalb durch `bergfried-icapd` (`/scan-response`): Er reicht alles an den ICAP-Dienst des Web-Proxys weiter und behält bis 16 MB als Kopie, bis der sich entschieden
hat. Scheitert der Scan, geht das Original weiter. Bei *sperren* fragt Squid den ICAP-Dienst wie bisher direkt.

Was dann mit dem Verkehr geschieht, steht im Feld `fail_closed` der TLS-Inspection:

| Schutz | gesperrt durch | durchgelassen durch |
|---|---|---|
| `proxy` | Umleitung auf einen toten Port | `health.py` legt `tls_bypass` an, das Firewall-Plugin lässt die Umleitung weg |
| `malware` | `response_mod` von os-squid (ohne bypass) | eigener ICAP-Dienst `bergfried_scan` mit `bypass=on` |
| `attacks` | `bypass=off` und 503 von `bergfried-icapd` (`ips_required`), solange die Testanfrage ausbleibt | `bypass=on` |
| `urls` | `bypass=off` | `bypass=on` |

OPNsense lässt leere Felder in der Konfiguration weg. Deshalb heißt das Feld „sperren“: fehlt es,
wurde nichts gewählt. Bestehende Installationen bekommen die Vorgabe durch `M0_2_1.php`.

## Geräte (lib/devices.py)

`bergfried.py devices` (cron, alle fünf Minuten) liest `list_hosts.py` (hostwatch, sonst ARP und NDP) und die Leases
von Dnsmasq und Kea. Schlüssel ist die MAC-Adresse, Zustand `devices.json`. Eigene, virtuelle (CARP) und
Multicast-Adressen fallen weg, ebenso alles außerhalb der internen Netze. Hostnamen stammen vom Gerät und
werden nur mit erlaubten Zeichen übernommen. Ereignisse der Schicht `device`.

`lib/sources/device.py` löst `device:<Name oder MAC>` in Policies auf, wie `user:` und `group:`. Solange eine Policy das nutzt,
läuft die Suche jede Minute; ändern sich Adressen, werden nur die Tabellen neu geschrieben. Eine Adresse gehört dem
Gerät, das sie zuletzt hatte.

## Verhalten und Mailberichte (lib/behavior.py, lib/mail.py)

`bergfried.py behavior` (cron, Minute 41) liest das Abfrage-Log von Unbound:

| Muster | Grenze |
|---|---|
| Regelmäßiger Kontakt | mindestens 12 Kontakte über 4 Stunden, 80 % der Abstände höchstens 10 % neben dem Median, Name höchstens 3 Clients bekannt |
| DNS-Tunnel | mindestens 100 verschiedene Namen pro Stunde unter einer Domain, im Mittel mindestens 25 Zeichen lang |
| DGA | mindestens 40 nicht existierende Domains pro Stunde |

Betriebssysteme, Zeitserver und Reputationsdienste sind ausgenommen, ebenso DNS-Forwarder. Jeder Fund
kommt einmal (`behavior.json`: 7 Tage bzw. 24 Stunden). Ereignisse der Schicht `behavior`.

`bergfried.py mail` (cron, 6:07) baut den Bericht aus `events.db`, `health.json` und der DNS-Statistik, Text und
HTML in einer Mail. Mailserver und Anmeldung stammen aus `OPNsense.monit.general`; das Kennwort steht nur in
`policy.json` (nur für root lesbar). Ausfälle verschickt `collect` sofort.

## Übersicht (lib/overview.py)

`bergfried.py overview` rechnet je Netz (Stichprobe: erste Adresse) und je Gerät aus der Statistik
von `bergfried-icapd`, welcher Schutz greift. Zustände: `on`, `part` (eingeschaltet, wirkt nicht)
und `off`, jeweils mit Grund. Ob entschlüsselt wird, entscheiden `tls_src.txt` und
`tls_status.json`, nicht die Einstellung.

## IPS im entschlüsselten Verkehr (lib/backends/inspection.py, contrib/src/mirror.rs)

```
Client -> Squid (SSL-Bump) -ICAP-> bergfried-icapd ---- wartet ----> weiter zum Server/Client
                                        |                   ^    ^
                       als HTTP-Verbindung (echte Client-IP) |    | Alarm einer sperrenden Regel
                                        v                   |    | (alerts.sock): sofort abbrechen
                                     tap3301 -> Suricata -> tap3302
                                             (netmap, IPS)
```

* **Urteil**: Suricata meldet nur Treffer, nie „sauber“. Freigegeben ist, was am zweiten
  Interface wieder herauskommt; `bergfried-icapd` zählt die Pakete jeder Verbindung (`Connection::verdict`).
  Kommt 2 s lang überhaupt kein Paket heraus, gilt Suricata als ausgefallen, dann entscheidet
  `ips_required` (siehe Überwachung). Kommen andere Pakete heraus, ist Suricata nur ausgelastet:
  dann wartet die Verbindung bis zu 10 s und wird danach gesperrt.
* `icap_service_failure_limit -1` in Squid ist Pflicht: Eine abgebrochene Übertragung zählt dort
  als Fehler des ICAP-Dienstes. Nach zehn davon ließe Squid ihn 30 s aus, Angriffe könnten die
  Prüfung also abschalten.
* **Zurückhalten** (`tee` in `main.rs`): Inhalte werden bis 256 kB oder 200 ms gesammelt und nach der
  Freigabe weitergegeben. Normale Seiten werden also ganz gestoppt, große Dateien mitten in der
  Übertragung abgebrochen, Live-Daten nicht aufgehalten.
* Höchstens 32 Pakete sind gleichzeitig unterwegs, sonst laufen die Warteschlangen der tap-Interfaces über.
* `http-body-inline: yes`: Suricata prüft jedes Paket sofort. Die naheliegende Einstellung
  `response-body-minimal-inspect-size: 0` übersah alles hinter den ersten Kilobytes.
* Gemessen mit `tools/prototype-inline.py` (Workflow `prototype`, FreeBSD 15.1): Anfrage 0,05 ms,
  Seite mit 50 kB 0,5 ms, Datei mit 1 MB 11 ms.
* Schalter: Feld `ips` im Modell des HTML-Filters, bedient auf der Seite *TLS inspection*. Der
  Dienst läuft, wenn der HTML-Filter oder `ips` eingeschaltet ist.
* `Accept-Encoding` wird auf gzip beschränkt, damit Suricata die Antworten auspacken kann.
* Die zweite Suricata ist dieselbe Software mit eigener Konfiguration. `inspection.py` übernimmt aus `bergfried-ips.rules` die Regeln, die
  HTTP betreffen. Netze, Benutzer-Datasets und ausgeschaltete Regeln gelten damit genauso.
* Anfrage und Antwort werden als zwei Verbindungen geschrieben. Die Client-Adresse ist die
  echte, die Server-Adresse eine Nummer aus 198.18.0.0/15 bzw. 2001:2::/48 (für Tests
  reservierte Netze). Regeln, die eine bestimmte Server-Adresse nennen, greifen nicht.
* Sperrende Regeln behalten `drop` und bekommen `gid:3301`, damit ihr Alarm das Warten sofort beendet.
  Gesperrt wird die eine Verbindung, nicht der Server.
* Profil *Clients* mit allen Regeln von ET Open (Dezember 2026): 12.576 von 29.571 Regeln
  betreffen HTTP, das Laden braucht rund 330 MB; im Betrieb kommen Puffer dazu.
* Geprüft wird das erste MB jeder Datei, ohne Bilder, Ton und Video. Die Rahmen tragen eine
  fremde Ziel-MAC, der Netzwerkstack der Firewall verwirft sie.
* Test: echter Squid und echte Suricata unter Linux, dazu `tools/test-inspection-freebsd.py`
  in der FreeBSD-VM der CI (tap, Startskripte, Dienst als `nobody`).

## MISP (os-bergfried-misp)

Provider `misp`, aktualisiert mit `bergfried update` (stündlich). Ist MISP
eingerichtet, ergänzt `lib/threat.py` die Selektoren `misp:ip` und `misp:all`.
Der API-Schlüssel steht in `policy.json`, die Datei ist nur für root lesbar.

`misp_sightings.py` (cron, alle 5 Minuten) sucht in neuen Ereignissen nach Adressen,
Domains und ClamAV-Signaturen (`MISP.Event-<id>.<hash>`) aus der letzten Abfrage und
meldet sie an `/sightings/add`. Nach einem Fehler werden dieselben Ereignisse erneut
gelesen, höchstens 24 Stunden zurück.

## Zeitpläne (lib/schedule.py)

Feld `schedule` einer Policy = Name eines Zeitplans aus *Firewall ▸
Schedules* (`FieldTypes/ScheduleField.php`). Das Template rendert die
Zeitpläne mit; `is_active()` ist eine Nachbildung von
`filter_get_time_based_rule_status()` (Wochentage 1–7 oder Tag/Monat-Paare,
Uhrzeit von–bis, Ende exklusiv). Außerhalb des Zeitplans behandelt der
Compiler die Policy als deaktiviert – für jedes Backend gleich – und
vermerkt `inactive` im Status. Unbekannte Zeitpläne gelten wie in OPNsense
als „immer“ (mit Warnung).

Cron (nur wenn eine aktive Policy einen Zeitplan hat): Minute 1, 16, 31, 46
`configctl bergfried schedule`. Das vergleicht den aktuellen Zustand mit
`schedule_state` aus `status.json` und ruft nur bei einer Änderung
`apply` auf (kompilieren, Filter-Reload, ggf. DNSBL, Suricata).

## Sprachen

Englisch steht im Quelltext und ist immer vollständig. Übersetzungen liegen neben jedem Plugin in
`data/bergfried/i18n/<Sprache>/<Plugin>.json` (englischer Text als Schlüssel). `Page` ist die Grundlage aller Seiten von Bergfried und
setzt vor den Übersetzer von OPNsense einen eigenen (`Translator`). Findet er nichts, fragt er OPNsense. Dessen Sprachdateien bleiben
unverändert. `tests/test_i18n.py` meldet fehlende und überflüssige Texte und prüft, ob die Skripte der Seiten gültig bleiben.

## Hochverfügbarkeit

| Plugin | Sync-Abschnitt | Dienst auf dem Backup |
|---|---|---|
| os-bergfried | `OPNsense.Bergfried` | `bergfried` → `configctl bergfried apply` |
| os-bergfried-dpi | `OPNsense.BergfriedDpi` | `bergfried` (der Compiler startet `bergfried-dpid`) |
| os-bergfried-tls | `OPNsense.BergfriedTls` | `bergfried_tls` → Template, `tls.py apply`, Proxy- und Filter-Reload |
| os-bergfried-encdns | `OPNsense.BergfriedEncDns` | `bergfried_encdns` → `encdns_apply.php` (Zertifikat exportieren, Optionen, Unbound-Neustart mit Rücknahme) |
| os-bergfried-htmlfilter | `OPNsense.BergfriedHtmlFilter` | `bergfried_icapd` → Templates, `htmlfilter.py apply`, Neustart, `inspect`, Proxy-Reload |
| os-bergfried-waf | `OPNsense.BergfriedWaf` | `bergfried_wafd` → Template, `waf.py apply` |
| os-bergfried-yara | `OPNsense.BergfriedYara` | `bergfried_yara` → `yara.py apply` |
| os-bergfried-identity | `OPNsense.BergfriedIdentity` | `bergfried_identity` → Template, `bergfried apply` |
| os-bergfried-misp | `OPNsense.BergfriedMisp` | `bergfried` |
| os-geoblock | `OPNsense.GeoBlock` | `geoblock` → Template, Filter-Reload, `geoblock reconfigure` |

OPNsense startet auf dem Backup-Knoten nur Dienste neu, die dort in der Liste stehen. Jeder
`_services()`-Eintrag erscheint deshalb auch, wenn die Einstellung schon aus, die Wirkung aber noch
da ist; sonst bliebe Abgeschaltetes auf dem Backup-Knoten aktiv. `tests/test_ha.py` prüft das.

Zertifikate, Zeitpläne und Aliase synchronisiert OPNsense selbst
(Abschnitte *Certificates*, *Schedules*, *Aliases*). Die Pseudo-Dienste
haben `nocheck`, sie haben keinen Prozess.

## DNS erzwingen (lib/enforce.py)

Einstellungen unter `//OPNsense/Bergfried/enforce`, Reiter *DNS enforcement*.

* **Namen** (DoH-Server, Canary-Domains) laufen als *virtuelle Policy*
  `bergfried-enforce` (Origin `enforce`, Aktion `reject` = NXDOMAIN) durch die
  normalen Backends: DNS und – bei Listen mit `sni: true` – die TLS/QUIC-
  Schicht. Sie steht nicht im Policy-Grid, aber im Dashboard. Selektoren:
  `bypass:doh` bzw. `bypass:vpn-proxy` (os-bergfried-webfilter, HaGeZi) und
  `enforce:canary` (Core, intern).
* **Ports** schreibt `compile_enforce()` nach `enforce.json`;
  `bergfried_enforce_firewall()` registriert daraus pro Schnittstelle:
  `rdr pass` TCP/UDP 53 → `127.0.0.1`/`::1` (Port 53, oder 5357 = ECH-Filter
  von dnsdist, nur wenn dnsdist läuft), `reject` für 853, für die Tabelle
  `bergfried_enf_doh` (Port 443) und optional UDP 443. Quelle ist jeweils
  `! <bergfried_enf_excl>` (Ausnahmen).
* Die DoH-Adressen (dibdot/DoH-IP-blocklists, GPL-3.0) liefert
  `Provider.networks('doh')` des Providers `bypass`; sie gehen bewusst nicht
  über den pf-Layer der Policy, damit die Ausnahmen gelten.
* ECH: mit `os-bergfried-dnsdist` geht die Umleitung an `127.0.0.1:5357`
  (dnsdist ohne HTTPS-Records), sonst ein Hinweis in den Warnungen.

## Deep Packet Inspection (os-bergfried-dpi)

*Firewall ▸ Bergfried ▸ Deep packet inspection*. Der Daemon `bergfried-dpid`
(C, im Paket unter `contrib/`, nDPI statisch gelinkt) bekommt seine
Konfiguration vom Backend `lib/backends/dpi.py`:

```
license lgpl                        # oder full (nicht-kommerziell)
expire 3600                         # Sperrdauer der Gegenstelle
interface vtnet1                    # Schnittstellen der DPI-Policies
exclude 192.168.40.0/24             # eigene Netze, Gateways
rule bergfried_dpi_<hash> 192.168.40.0/24 bittorrent,cat:vpn
```

Ablauf pro Verbindung: libpcap liefert eine Kopie der Pakete, nDPI
klassifiziert in den ersten bis zu 32 Paketen. Passt eine Regel (lokale Seite
im Quellnetz, Gegenstelle nicht in `exclude`), führt der Daemon
`pfctl -t <tabelle> -T add <gegenstelle>` und `pfctl -k <lokal> -k <gegenstelle>`
aus. Die pf-Regel dazu (`from <netz> to <bergfried_dpi_…>`) registriert
`bergfried_dpi_firewall()`; vor jedem Filter-Reload sichert der Hook den
aktuellen Tabelleninhalt in eine Datei, damit Sperren den Reload überleben.
Alle fünf Minuten laufen Einträge per `pfctl -T expire` ab.

**Ohne Rechte (ab 0.68):** Der Prozess, der die Pakete auswertet, öffnet Mitschnitt und divert-Socket, wechselt in das leere Verzeichnis `/var/empty` und
gibt root ab (Benutzer 28021, keine neuen Prozesse, keine Dateien). Was Rechte braucht, erledigt ein Hilfsprozess, der nie ein Paket sieht. Er nimmt über ein
Socket-Paar nur sechs Aufträge an: Adresse in die Tabelle einer Regel (mit Nummer statt Name, eigene Netze lehnt er ab), Tabellen altern lassen, Ereignis,
Statistik in Stücken, Statistik schreiben, Protokollzeile. Kommt eine VPN-Schnittstelle zurück, startet der Dienst neu, denn nur root öffnet den Mitschnitt.

Nur Ergebnisse mit nDPI-Konfidenz *DPI*, *DPI cache*, *custom rule* oder
*match by IP* sperren; Vermutungen nach Port, partielle oder „aggressive“
Treffer erscheinen nur in der Statistik (`/var/db/bergfried/dpi_stats.json`,
Seite *Deep packet inspection* und Dashboard).

### Im Datenpfad (`inline 8021`)

`ipfw` reicht TCP und UDP der Policy-Schnittstellen an einen divert-Socket, weiter geht nur, was der Daemon
zurückgibt. Eine erkannte Verbindung verwirft er selbst, der Absender bekommt bei TCP ein RST.
Tabellen und pf-Regeln braucht es dafür nicht.

* **Warum nicht pf:** `divert-to` gibt es nur an Regeln, die erlauben. Bergfried müsste Verkehr also
  freigeben, bevor die Regeln des Administrators entschieden haben.
* **Reihenfolge:** OPNsense prüft eingehend erst pf, dann ipfw, ausgehend umgekehrt
  (`sync_fw_hooks.py`). pf hat also entschieden, bevor der Daemon ein Paket sieht.
* **Weitergabe als ausgehend:** Ein eingehendes Paket, das der Daemon als eingehend zurückgibt, läuft erneut
  durch pf. pf löscht dabei die Marke von ipfw, das Paket käme endlos wieder. Der Daemon verringert deshalb
  die TTL selbst und gibt es als ausgehend weiter.
* **Regeln:** Set 7. Nummer 2890 überspringt eigene Netze und TTL 1, 2900 leitet um, 65533 erlaubt den Rest. Ein
  Wächterprozess legt sie an, sobald der Arbeitsprozess sich meldet, entfernt sie bei Absturz sofort und nach
  acht Sekunden ohne Lebenszeichen, und setzt sie neu, wenn OPNsense `ipfw` neu geladen hat.
* **Sperren bei Ausfall** (`closed <Schnittstelle>`): Set 6 enthält dieselben Ausnahmen und statt der Umleitung ein `deny`. Immer ist nur eines der
  beiden Sets eingeschaltet, der Wechsel ist ein einziger Befehl, dazwischen rutscht kein Paket durch. Neue Regeln entstehen seit
  `os-bergfried-dpi` 0.15 abgeschaltet in den Sets 12 und 13 und tauschen dann mit `ipfw set swap` den Platz; die alten gelten bis dahin. Lädt OPNsense `ipfw` neu, fehlen die Regeln bis zu einer Sekunde. Beendet der Administrator den Dienst, entfernt der Wächter beide.
* **Kopie nebenbei:** Was ipfw nicht vom Client her sieht (Squid, Regeln mit Gateway), entscheidet weiter die
  Kopie. Ihre Urteile warten 1,5 Sekunden und entfallen, wenn der Datenpfad die Verbindung kennt.
* **Unbekannt** gilt nur für Verbindungen, deren Anfang der Daemon gesehen hat. Sonst träfe es nach jedem
  Neustart laufende Verbindungen.

Test auf FreeBSD: `tools/test-inline-freebsd.sh`.

Lizenz: nDPI ist LGPL-3.0; der Daemon ist BSD-lizenziert und im Quelltext
beigelegt, damit ist statisches Linken zulässig. Die Dissektoren für TLS,
QUIC, DNS und DHCP lädt nDPI nur im Modus `NDPI_LICENSE_NOT_FOR_PROFIT_LGPL`
(Einstellung „Full“).

## TLS-Inspection (os-bergfried-tls)

*Firewall ▸ Bergfried ▸ TLS inspection*. Bergfried bringt keinen eigenen
Proxy mit, sondern steuert das Squid-Plugin (os-squid):

| Teil | Wer | Wie |
|---|---|---|
| Entschlüsseln (SSL-Bump, CA, Zertifikatserzeugung) | os-squid | unverändert, eigene Einstellungen |
| Umleitung | Bergfried | `bergfried_tls_firewall()`: `rdr` TCP 443 mit eigener Regel im Filter (Priorität 149900; `rdr pass` ginge an Quarantäne, neuen Geräten und Datenvolumen vorbei; was eine Sperre nach Adresse trifft, nimmt `bergfried_not_to_proxy()` vorher mit `no rdr` aus) → `127.0.0.1`/`::1` Port *SSL inspection* von Squid, optional 80 → Proxy-Port; nur für Tabelle `bergfried_tls_src` |
| QUIC | Bergfried | `block` UDP 443 aus derselben Tabelle (Priorität 150000) |
| Nie entschlüsseln | Bergfried | `/usr/local/etc/squid/pre-auth/30-bergfried-tls.conf` ergänzt die ACL `bump_nobumpsites` von os-squid um `bergfried_nobump.acl` |

Die Tabelle `bergfried_tls_src` enthält die gewählten Netze (sonst die Netze
der Schnittstellen) und die Ausnahmen als negierte Einträge (`!host`).
`scripts/bergfried/tls.py apply` schreibt Tabelle, `tls_rules.json`,
No-Bump-Liste und `tls_status.json` und prüft dabei die Einstellungen von
os-squid (aktiv, transparent, SSL-Bump, CA, Schnittstellen). Ist etwas nicht
in Ordnung, bleibt die Umleitung aus – es wird nie Verkehr auf einen Proxy
geschickt, der ihn nicht annimmt.

Die Kategorien der No-Bump-Liste kommen über den Provider `category` von
os-bergfried-webfilter (gleicher Download, gleiche Mindestabstände);
`configctl bergfried_tls update` aktualisiert sie täglich und lädt Squid neu,
wenn sich die Liste ändert.

## Verschlüsseltes DNS (os-bergfried-encdns)

*Services ▸ Unbound DNS ▸ Encrypted DNS (DoT/DoH)*. Unbound in OPNsense (1.26,
im Port fest mit `--with-libnghttp2` gebaut) beantwortet DoT und DoH selbst:

```
Client ──DoT 853/tcp──┐
                      ├──▶ Unbound (sieht die Client-IP direkt)
Client ──DoH 4443/tcp─┘
```

- Template → `/usr/local/etc/bergfried/encdns_unbound.conf` (`interface:
  …@853/@4443`, `tls-port`, `https-port`, `http-endpoint`,
  `tls-service-key/pem` im Chroot `/var/unbound/`, `access-control`).
- `encdns_apply.php` exportiert das Zertifikat aus *System ▸ Trust* nach
  `/var/unbound/bergfried_encdns.{crt,key}` und kopiert die Optionen nur bei
  aktivem Plugin nach `/usr/local/etc/unbound.opnsense.d/` (sonst zeigt
  OPNsense dauerhaft den Hinweis „Configuration override“). Beim Abschalten:
  leere Datei, Unbound-Neustart (das Startskript kopiert nur, löscht nie),
  dann entfernen.
- Startet Unbound nach der Änderung nicht innerhalb von 10 Sekunden, wird die
  Datei zurückgenommen und Unbound erneut gestartet – DNS fällt nie aus.
- Freigaberegeln für die aktiven Ports auf den gewählten Interfaces legt das
  Plugin selbst an (Priorität 140000).
- DoQ und DoH über HTTP/3: Unbound ist ohne QUIC (ngtcp2) gebaut. Das
  übernimmt dnsdist aus `os-bergfried-dnsdist` (siehe unten).
- Getestet (CI): `unbound-checkconf` und ein echter Unbound mit der
  gerenderten Konfiguration beantwortet normales DNS, DoT und DoH.

## dnsdist (os-bergfried-dnsdist)

OPNsense liefert dnsdist nicht mit. `tools/build-dnsdist.sh` baut es in der CI
(Workflow `dnsdist`, FreeBSD 15.1) aus dem **unveränderten** Port
`dns/dnsdist` des OPNsense-Ports-Baums (Commit in `tools/dnsdist.conf`), mit den
Build-Einstellungen von OPNsense 26.7 (`ssl=openssl`, Lua 5.4) und gegen die
Bibliotheken aus dem OPNsense-Paketangebot. Bibliotheken, die OPNsense nicht hat
(z. B. quiche, re2), werden mitpaketiert. Die Pakete liegen als Assets am Release
`deps` und kommen bei jedem Lauf des Workflows `packages` ins Repo.

Das Plugin hat keine eigene Seite. Die Templates entscheiden aus zwei Quellen:

| Aufgabe | Schalter | Weg |
|---|---|---|
| DoQ | Encrypted DNS: *DNS over QUIC* | Client UDP 853 → `rdr pass` → dnsdist `127.0.0.1:5358` |
| DoH3 | Encrypted DNS: *DoH over HTTP/3* | Client UDP 4443 → `rdr pass` → dnsdist `127.0.0.1:5359` |
| ECH-Filter | DNS-Erzwingung: *HTTPS-Records verwerfen* | DNS-Umleitung → dnsdist `127.0.0.1:5357`, `QTypeRule(65) → NOERROR` |

- Unbound belegt auf seinen DoT/DoH-Ports auch UDP; dnsdist lauscht deshalb nur
  lokal, die Firewall leitet die UDP-Ports um.
- dnsdist reicht alles mit PROXY-v2-Header an Unbound `127.0.0.1:5354`
  (`proxy-protocol-port`, Datei in `unbound.opnsense.d` nur solange dnsdist
  gebraucht wird; Rücknahme, wenn Unbound damit nicht startet). Unbound
  entscheidet über Zugriff, Blocklisten und Statistik anhand der Client-IP.
- `dnsdist_apply.php`: Template → `rc.conf.d` (YES/NO), Zertifikat aus
  encdns, `dnsdist --check-config`, Unbound-Port, Neustart. Aufgerufen von
  encdns (*Apply*, HA), vom Core bei geänderter DNS-Erzwingung und über die
  Dienstliste.
- Ausfallsicher: `bergfried_enforce_firewall()` leitet nur auf 5357 um, wenn
  dnsdist läuft; sonst Port 53 von Unbound. Beim Booten lädt
  `rc.syshook.d/start/60-bergfried-dnsdist` die Regeln nach, sobald dnsdist läuft.
- Getestet: Templates; ECH-Filter Ende-zu-Ende (dnsdist 1.8 → PROXY → Unbound:
  A beantwortet, HTTPS leer, Unbound sieht die HTTPS-Anfrage nie);
  DoQ/DoH3-Listener per `--check-config` mit dem FreeBSD-Build.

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

Durchsetzung: DNS-Schicht und, wenn eingeschaltet, die TLS/QUIC-Schicht (Suricata), die
Apps auch bei fremdem oder verschlüsseltem DNS am Servernamen erkennt. Telegram
zusätzlich über seine festen Netze in pf.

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
| `/usr/local/etc/bergfried/dpid.conf` | Konfiguration von `bergfried-dpid` |
| `/var/db/bergfried/dpi_rules.json` | pf-Regeln für die DPI-Tabellen |
| `/var/db/bergfried/dpi/*.txt` | gesicherter Inhalt der DPI-Tabellen (Filter-Reload) |
| `/var/db/bergfried/dpi_stats.json` | erkannte Protokolle pro Client (alle 30 s) |
| `/usr/local/etc/bergfried/tls.json` | gerenderte Einstellungen der TLS-Inspection und von os-squid |
| `/var/db/bergfried/tls_src.txt`, `tls_rules.json`, `tls_status.json` | Umleitung: Quellnetze, Regeln, Status |
| `/usr/local/etc/squid/bergfried_nobump.acl` | nie entschlüsselte Sites (Squid-ACL) |
| `/var/db/bergfried/events.db` | Ereignis-Log (SQLite) |
| `/var/db/bergfried/ips.json`, `/usr/local/etc/suricata/rules/bergfried-ips.rules` | IPS-Profile: Gruppen, Regeln |
| `/var/db/bergfried/inspection/` | Regeln und Konfiguration der zweiten Suricata |
| `/var/db/bergfried/learn.json`, `learned.json` | Namen und gelernte Adressen für Routing und Bandbreite |
| `/var/db/bergfried/identity/` | Anmeldungen, Gruppen, Agenten |
| `/var/db/bergfried-htmlfilter/` | Einstellungen, Listen und Statistik von `bergfried-icapd` (läuft als `nobody`) |

configd startet Skripte mit umask 027 und legt fehlende Verzeichnisse mit 0750 an. Was
ein Dienst ohne root-Rechte lesen soll, braucht deshalb ausdrücklich gesetzte Rechte:
`tls.py permissions` gibt `/usr/local/etc/squid` der Gruppe `squid` (auch nach der
Installation), `htmlfilter.py` öffnet sein Verzeichnis für `nobody`.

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
- Engines im Paketpfad: möglichst **eine** (Suricata mit netmap). Der
  nDPI-Daemon schaut passiv mit und kommt nur auf Wunsch in den Datenpfad, die zweite
  Suricata sieht nur den Klartext von Squid, zwischen zwei eigenen tap-Interfaces.
- Lizenz BSD-2-Clause, wie OPNsense.
