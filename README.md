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
| `security/bergfried` | `os-bergfried` | Policy-Modell, eigene Objekte, Compiler, pf-Backend | 0.2 (Entwicklung) |
| `security/geoblock` | `os-geoblock` | Länder-Aliase, Länderkarte, Dashboard-Widget „Access map“ | 1.1 (Entwicklung); liefert Länder als `country:`-Selektoren für Bergfried, funktioniert auch allein |

Weitere Ideen: Internet-Service-Katalog, AD-Benutzer und -Gruppen,
Webfilter-Kategorien über Unbound, Application Control über Suricata und nDPI.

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

Der Compiler lässt sich ohne OPNsense testen:

```sh
python3 -m pytest security/*/tests
```

## Lizenz

BSD-2-Clause, siehe [LICENSE](LICENSE).
