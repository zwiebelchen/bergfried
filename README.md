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
| `security/bergfried` | `os-bergfried` | Policy-Modell, Objekte, Compiler, pf-, DNS- und TLS/QUIC-Backend (Suricata), Werbefilter-Reiter, Dashboard und Lobby-Widget | 0.7 (Entwicklung) |
| `security/bergfried-appcontrol` | `os-bergfried-appcontrol` | Application Control: 67 Apps/Dienste als `app:`-Selektoren, Reiter *Applications* mit Kacheln; per DNS und TLS/QUIC-SNI | 0.2 (Entwicklung) |
| `security/bergfried-encdns` | `os-bergfried-encdns` | Verschlüsseltes DNS für Clients: DoT, DoH (auch HTTP/3) und DoQ über dnsdist vor Unbound, echte Client-IP per PROXY-Protokoll | 0.1 (Entwicklung) |
| `security/bergfried-webfilter` | `os-bergfried-webfilter` | Webfilter: UT1-Kategorien (`category:`) und Werbe-/Tracking-Listen von HaGeZi (`ads:`), durchgesetzt per DNS | 0.1 (Entwicklung) |
| `security/geoblock` | `os-geoblock` | Länder-Aliase, Länderkarte, Dashboard-Widget „Access map“ | 1.1 (Entwicklung); liefert Länder als `country:`-Selektoren für Bergfried, funktioniert auch allein |

Als Nächstes: QUIC/ECH/DoH-Kontrolle („DNS erzwingen“), AD-Benutzer und
-Gruppen, HA-Sync und Zeitpläne. Später: nDPI für Protokolle ohne SNI.

Wie alles zusammenspielt, steht in [docs/ARCHITEKTUR.md](docs/ARCHITEKTUR.md).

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

Sind `suricata` und `dnsdist` installiert, prüfen die Tests die erzeugten
Suricata-Regeln (`suricata -T`) und die dnsdist-Konfiguration
(`dnsdist --check-config`) mit den echten Programmen; die CI tut das bei
jedem Push.

## Lizenz

BSD-2-Clause, siehe [LICENSE](LICENSE).
