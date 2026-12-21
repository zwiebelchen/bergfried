# os-geoblock – Länder-Aliase und Zugriffskarte für OPNsense

Länderbasierte Firewall-Aliase **ohne Account, ohne Lizenzschlüssel**, mit grafischer
Länderauswahl (klickbare Weltkarte) und einem Dashboard-Widget, das zeigt, aus welchen
Ländern Zugriffe kamen und wie viele davon geblockt wurden.

> Status: erste Version (1.0, devel). Auf echter OPNsense-Hardware noch nicht getestet,
> bitte zuerst auf einer Test-Firewall ausprobieren.

## Funktionen

- **Länderlisten** (Firewall ▸ GeoBlock): beliebig viele Listen, jede wird zu einem
  Firewall-Alias `__geoblock_<name>` (Typ *external*), nutzbar in jeder Filter- oder NAT-Regel.
- **Karte**: Länder per Klick an-/abwählen, Zoom per Mausrad, daneben durchsuchbare Liste
  (auch für Kleinstaaten, die auf der Karte kaum zu treffen sind).
- **Datenquellen**
  - `ipdeny.com` (Standard): frei, ohne Anmeldung.
  - `OPNsense GeoIP`: verwendet die Daten, die OPNsense unter *Firewall ▸ Aliases ▸ GeoIP settings*
    ohnehin lädt (z. B. MaxMind). Das Plugin lädt dann selbst nichts herunter.
- **Dashboard-Widget „Access map“**: Weltkarte + Top-Länder, geblockt/erlaubt, Zeitraum
  (1 h bis 30 Tage) und Interfaces wählbar. Grundlage ist das Firewall-Log, es zählen also
  nur Regeln mit aktiviertem Logging (die Standard-Block-Regel loggt standardmäßig).

## Fairer Umgang mit ipdeny.com

ipdeny erlaubt laut [Fair-Use-Regeln](https://www.ipdeny.com/usagelimits.php) höchstens
5000 Zonen-Downloads pro Tag und IP, höchstens 5 gleichzeitige Verbindungen und empfiehlt
0,5–1 s Pause zwischen Anfragen. Wer das missbraucht, wird gesperrt (auch ganze /24-Netze).
Weitergeben dürfen wir die Daten ohne Erlaubnis nicht, deshalb lädt jede Firewall sie selbst.

Das Plugin
- lädt nur **zwei Archive** (alle Länder IPv4 + IPv6), nacheinander mit 1 s Pause,
- lädt **höchstens alle 24 Stunden** – fest im Code, auch bei manuellem Start und
  unabhängig von der Einstellung (Minimum 24 h, Maximum 720 h),
- fragt mit `If-Modified-Since` an (unveränderte Daten werden nicht erneut übertragen),
- versucht es nach einem Fehler frühestens nach einer Stunde erneut,
- meldet sich mit dem User-Agent `OPNsense-os-geoblock/<version>`.

## Aufbau

```
src/opnsense/scripts/OPNsense/GeoBlock/geoblockctl.py   Download, pf-Tabellen, Log-Statistik (Python, nur stdlib)
src/opnsense/mvc/app/models/OPNsense/GeoBlock/          Model (Einstellungen + Listen), ACL, Menü
src/opnsense/mvc/app/models/OPNsense/Firewall/DynamicAliases/GeoBlockAliases.php
                                                        registriert die Aliase dynamisch
src/opnsense/mvc/app/controllers/OPNsense/GeoBlock/     GUI + API
src/opnsense/mvc/app/views/OPNsense/GeoBlock/index.volt Oberfläche (Listen, Karte, Einstellungen, Status)
src/opnsense/www/js/geoblock/                           Kartenkomponente + Kartendaten (Natural Earth, gemeinfrei)
src/opnsense/www/js/widgets/                            Dashboard-Widget
src/opnsense/service/                                   configd-Aktionen + Konfig-Template
src/etc/inc/plugins.inc.d/geoblock.inc                  Cron (stündlich update, alle 5 min Statistik)
```

Daten liegen unter `/var/db/geoblock` (Länderdaten, Lookup-Index, `stats.db`).

## Zum Testen installieren (ohne Paket)

Auf der OPNsense als root (Dateien vorher z. B. per `scp` nach `/root/os-geoblock` kopieren):

```sh
cd /root/os-geoblock
cp -R src/etc/* /usr/local/etc/
cp -R src/opnsense/* /usr/local/opnsense/
chmod +x /usr/local/opnsense/scripts/OPNsense/GeoBlock/geoblockctl.py /usr/local/etc/rc.syshook.d/start/50-geoblock
service configd restart
configctl template reload OPNsense/GeoBlock
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json
pluginctl -s cron restart
```

Danach: *Firewall ▸ GeoBlock* öffnen, Liste anlegen, Länder wählen, **Apply**.
Beim ersten Apply werden die Länderdaten geladen.

Achtung: Diese Dateien werden bei einem Firmware-Update **nicht** entfernt, aber auch nicht
gepflegt. Für den Dauerbetrieb das Plugin als Paket bauen.

## Als Paket bauen

Ordner in einen eigenen Fork von `opnsense/plugins` nach `security/geoblock` legen und auf
einer OPNsense-Build-Umgebung `make package` ausführen (siehe
[OPNsense-Doku](https://docs.opnsense.org/development/workflow.html)).

## Beispiel: SSH nur aus Deutschland

1. Liste `de` mit Land *Germany* anlegen, Apply.
2. *Firewall ▸ Rules ▸ WAN* (bzw. Port-Forward): Source `__geoblock_de`, Ziel-Port 22, Pass.
3. Logging an der Regel aktivieren, wenn die Karte auch erlaubte Zugriffe zeigen soll.

## Lizenz

BSD-2-Clause. Kartendaten: [Natural Earth](https://www.naturalearthdata.com/) (gemeinfrei).
Länderdaten werden zur Laufzeit von der gewählten Quelle geladen und gehören deren Anbietern.
