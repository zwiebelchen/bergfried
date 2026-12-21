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
        │   unbound  Domains                   (geplant)   │
        │   suricata SNI/JA4/App-Layer         (geplant)   │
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
| `app` | Application Control | geplant |
| `category` | Webfilter-Kategorien | geplant |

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

## Abläufe

- **Apply** (GUI): Template rendern → `configctl bergfried compile` →
  `configctl filter reload`.
- **Stündlich** (Cron, Minute 17): `configctl bergfried update` – Provider
  aktualisieren, neu kompilieren, Tabelleninhalte live mit
  `pfctl -T replace` tauschen (kein Filter-Reload nötig).

## Grundsätze für weitere Plugins

- Neue Funktionen hängen sich in bestehende Menüs, nicht in neue Hauptmenüs.
- Jede Funktion ist über die API erreichbar.
- Engines im Datenpfad: höchstens **eine** Inline-Engine (Suricata). Ein
  späterer nDPI-Daemon schaut passiv mit und setzt über pf-Tabellen durch.
- Lizenz BSD-2-Clause, wie OPNsense.
