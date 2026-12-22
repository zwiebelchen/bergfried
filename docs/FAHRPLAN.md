# Fahrplan zur NGFW

Stand: Dezember 2026. Nur Open Source, Originalsoftware unverändert.
„Fertig“ heißt: gebaut und automatisch getestet. Auf einer echten OPNsense
erprobt ist davon nur, was die README nennt.

## Fertig

| Thema | Umsetzung |
|---|---|
| Application Awareness | 146 Apps, `dpi:unknown`, Beobachten ohne Sperren, Bandbreite pro App |
| Routing nach App / SD-WAN | Gateway oder Gateway-Gruppe pro Policy, Adressen aus dem DNS gelernt |
| Einrichtung | Gesamtpaket und Assistent mit Empfehlungen; TLS-Inspection und Malware-Prüfung mit einem Knopf |
| Security policies | Aktion pro App für eine Gruppe: Allow, Block, Reject, Limit, Route, Inspect |
| App-Übersicht | Anwendungen pro Client, Domains ohne Anwendung |
| IPS pro Policy | Profile Clients, Servers, DMZ, Virtual patching |
| IPS für Benutzer und Gruppen | Anmeldungen ohne Neuladen der Regeln |
| SafeSearch, URL-Regeln | pro Security policy |
| IPS im entschlüsselten Verkehr | Klartext läuft durch eine zweite Suricata; weiter geht nur, was sie freigibt |
| Ausfallverhalten | jede Minute geprüft, ob jeder Schutz wirkt; Meldung; Wahl „sperren oder durchlassen“ |
| YARA | YARA Forge und eigene Regeln über ClamAV |
| MISP | Adressen, Domains, Datei-Hashes; Sightings |
| HTML-Filter | Werbung, Cookie-Hinweise, YouTube (experimentell) |

## Als Nächstes

Erst zuverlässig, dann mehr Funktionen. Der Praxistest für den Meilenstein läuft neben den neuen
Funktionen weiter.

### Meilenstein „Inspection Core 1.0“

Die Prüfung im entschlüsselten Verkehr hält Last, Fehlern und echten Clients stand:

| Prüfung | Stand |
|---|---|
| Überlast und Paketverlust | automatisch getestet: 50 Verbindungen gleichzeitig, nichts verloren, kein Angriff vollständig durchgekommen |
| Absturz von Suricata mitten in einer Übertragung | automatisch getestet, mit Wiederanlauf |
| Verlust eines TAP-Interfaces und Wiederherstellung | Test auf FreeBSD in der CI |
| IPv4 und IPv6 | automatisch getestet, auch auf FreeBSD |
| Große Dateien, zerstückelte Nachrichten | automatisch getestet: 20 MB, Chunks von 7 Byte |
| Gepackte Antworten, Chunked Transfer | automatisch getestet: gzip |
| Sperren oder durchlassen bei Ausfall | automatisch getestet, mit echtem Squid |
| Echte OPNsense mit echten Clients | **offen** |

### Reihenfolge

1. **Betrieb** – gebaut: Abgleich bei Hochverfügbarkeit samt Abschalten, frühere Versionen
   (`bergfried-rollback`), Stückliste (SBOM). Offen: Test mit zwei echten Knoten.
2. **Application Control im Datenpfad** – gebaut (`ipfw divert` statt `divert-to` von pf, Gründe in
   ARCHITEKTUR.md), abschaltbar und zunächst aus. Offen: Praxistest, danach Voreinstellung überdenken; über
   2,5 Gbit/s entschiedene Verbindungen am Daemon vorbeileiten (Prototyp: `ipfw table type flow`).
3. **Berichte per Mail** und **Verhaltensanalyse** (Beaconing, DNS-Tunnel, DGA) – gebaut. Offen: Praxistest,
   vor allem die Zahl der Fehlalarme.
4. **WAF für eigene Webserver** (`os-bergfried-waf`): [Coraza](https://github.com/corazawaf/coraza)
   (Apache-2.0) mit dem OWASP Core Rule Set hinter dem Reverse Proxy der Firewall. Zuerst nur melden,
   dann sperren; Ausnahmen mit einem Klick aus dem Ereignis-Log. OPNsense hat bisher OPNWAF
   (nur Business Edition) und NAXSI im nginx-Plugin (ohne mitgelieferte Regeln). Keines der
   Reverse-Proxy-Plugins bringt Coraza mit, es braucht also einen eigenen kleinen Dienst.
   Machbarkeit auf FreeBSD geprüft (`tools/prototype-waf`): 5 von 5 Testangriffen gesperrt, 2 von 2 harmlosen
   Anfragen durchgelassen, 25 MB Programm, 50 MB Speicher, etwa 17 ms pro Anfrage (ohne WAF 0,2 ms).
5. **Geräteerkennung** – gebaut: Name, Hersteller, Meldung bei neuen Geräten. Offen: Geräte als Ziel von
   Policies und Quarantäne für unbekannte Geräte (Grundlage für NAC).

Die frühere Betriebsart des IPS im entschlüsselten Verkehr (nur lauschen) steckt noch in
`mirror.rs` und entfällt nach dem Praxistest.

Bewusst nicht geplant ist eine neue gemeinsame Engine für alle Prüfungen: Squid reicht den Verkehr
schon nacheinander an URL-Regeln, ClamAV/YARA und Suricata weiter, `lib/health.py` zeigt den
Zustand an einer Stelle.

## Danach

| Thema | Weg | Aufwand |
|---|---|---|
| Sandbox | CAPEv2 auf eigenem Server; ICAP-Dienst reicht unbekannte Dateien weiter. Die Datei wird nicht aufgehalten, der Client kommt nach dem Befund in Quarantäne | groß |
| Oberfläche mehrsprachig | Englisch bleibt die erste Sprache, Deutsch als zweite. Alle Texte stehen schon in `lang._()`; zu klären ist, wie ein Plugin eigene Übersetzungen neben denen von OPNsense mitbringt | mittel |
| Tiefere Verkehrsanalyse | Zeek optional auf einem Spiegelport | mittel |
| Identity | mehrere Domänen, RADIUS-Accounting (deckt 802.1X ab), Entra ID über OIDC am Captive Portal, Terminalserver-Agent | je mittel |
| DLP | Muster (IBAN, Kreditkarten mit Prüfziffer, Schlüsselwörter, Fingerabdrücke eigener Dokumente) in Uploads, die `bergfried-icapd` schon sieht. Text aus Office und PDF braucht einen eigenen, abgeschotteten Prozess | mittel |
| Zentrale Verwaltung | Policies und Objekte per API auf mehrere Firewalls verteilen, Stände in Git (Rollback, Audit); für große Umgebungen zusätzlich OPNsense-API und Ansible | groß |
| ZTNA / NAC | NAC: 802.1X mit FreeRADIUS (os-freeradius), Zuordnung der Adressen über RADIUS-Accounting. ZTNA: Veröffentlichung interner Dienste hinter Anmeldung (OIDC) am Reverse Proxy, Gerätezustand über Zertifikat | groß |

## Vergleich mit Sophos Firewall und FortiGate

Stand Dezember 2026, nach der Funktionsliste von Sophos und dem Handbuch von FortiOS 7.6.

| Funktion | Sophos | FortiGate | Bergfried |
|---|---|---|---|
| IPS, Application Control, Webfilter, DNS-Filter, TLS-Inspection, Virenscan | ja | ja | ja |
| Benutzer aus dem AD, Captive Portal, VPN | ja | ja | ja |
| SD-WAN, Hochverfügbarkeit | ja | ja | ja, mit OPNsense |
| Virtual patching | – | ja | ja (IPS-Profil) |
| Fremde Bedrohungsdaten | ja | ja | MISP und freie Listen |
| Erkennung von DGA und auffälligem Verhalten | NDR in der Cloud | – | ja, aus dem DNS-Log |
| WAF | ja | einfach, sonst FortiWeb | geplant |
| Sandbox | ja, Cloud | ja, FortiSandbox | später (CAPEv2) |
| DLP | in E-Mails | ja | später |
| ZTNA | ja | ja | später |
| Kontrolle von Cloud-Diensten (CASB) | Übersicht | ja | nur als Anwendung |
| YouTube nach Kanal filtern | – | ja | nein, nur eingeschränkter Modus |
| Datenkontingente pro Benutzer | ja | – | nein |
| Mailschutz | ja | ja | nicht geplant, dafür gibt es eigene Gateways |
| Zentrale Verwaltung | ja, Cloud | FortiManager | später |

„–“ heißt: in der gelesenen Quelle nicht gefunden.

## Vorhanden, nur anders benannt

* SLA-Messung, Failover, Lastverteilung: Gateway-Gruppen von OPNsense.
* SIEM-Anbindung: Ereignisse als `key=value` über Syslog.
* REST-API, RBAC, Konfigurationsstände mit Rollback (eine Firewall): OPNsense.
* MFA für VPN und Oberfläche: TOTP von OPNsense.

## Was offene Software hier nicht leistet

* Zero-Day-Schutz auf Herstellerniveau: Dafür fehlen Telemetrie und ein
  Analystenteam. Sandbox und MISP verkleinern die Lücke, schließen sie nicht.
* Jede verschlüsselte Anwendung erkennen. Das kann auch kein Hersteller;
  Bergfried zeigt Unsicherheit als „guessed“ oder `unknown`.
