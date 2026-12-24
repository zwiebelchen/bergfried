# Fahrplan zur NGFW

Stand: Dezember 2026. Nur Open Source, Originalsoftware unverändert.
„Fertig“ heißt: gebaut und automatisch getestet. Wie gut jede Funktion erprobt ist, steht
im Handbuch unter *Wie gut ist was erprobt?*, die Ergebnisse in [TESTS.md](TESTS.md).

## Fertig

| Thema | Umsetzung |
|---|---|
| Application Awareness | 217 Apps, `dpi:unknown`, Beobachten ohne Sperren, Bandbreite pro App |
| Routing nach App / SD-WAN | Gateway oder Gateway-Gruppe pro Policy, Adressen aus dem DNS gelernt |
| Einrichtung | Gesamtpaket und Assistent mit Empfehlungen; TLS-Inspection und Malware-Prüfung mit einem Knopf |
| Security policies | Aktion pro App für eine Gruppe: Allow, Block, Reject, Limit, Route, Inspect |
| App-Übersicht | Anwendungen pro Client, Domains ohne Anwendung |
| IPS pro Policy | Profile Clients, Servers, DMZ, Virtual patching |
| IPS für Benutzer und Gruppen | Anmeldungen ohne Neuladen der Regeln |
| SafeSearch, URL-Regeln | pro Security policy |
| TLS-Inspection auf Handys | nur Browser entschlüsseln, Apps laufen durch; pro Benutzer, Gerät oder Netz |
| Schädliche Seiten unter großen Diensten | rund 300.000 einzelne Adressen bei GitHub, Google Docs, Dropbox, Kurzlinks; im entschlüsselten Verkehr |
| IPS im entschlüsselten Verkehr | Klartext läuft durch eine zweite Suricata; weiter geht nur, was sie freigibt |
| Ausfallverhalten | jede Minute geprüft, ob jeder Schutz wirkt; Meldung; Wahl „sperren oder durchlassen“ |
| YARA | YARA Forge und eigene Regeln über ClamAV |
| Bekannte Dateien | Prüfsummen von ESET, signature-base, auf Wunsch MalwareBazaar, eigene Listen und Ausnahmen |
| MISP | Adressen, Domains, Datei-Hashes; Sightings |
| HTML-Filter | Werbung, Cookie-Hinweise, YouTube (experimentell) |
| Mehrere Domänen, Entra ID | mehrere LDAP-Server; Gruppen über Microsoft Graph; Anmeldeseite mit OpenID Connect |
| Freigabe neuer Geräte | neue Geräte nur ins Internet oder gar nicht, bis sie freigegeben sind |
| ZTNA | Anmeldung mit Entra ID oder OpenID Connect vor internen Webseiten, pro Benutzer und Gruppe; auf Wunsch nur auf Geräten mit Zertifikat der eigenen CA |
| Private und geschäftliche Konten | Microsoft 365 und Google Workspace: nur erlaubte Organisationen |
| DLP | Nummern, Wörter, Muster und eigene Dokumente in Uploads, auch in Office, PDF und Archiven; pro Benutzer und Gruppe |
| Cloud-Dienste (CASB) | 63 Dienste: Nutzung pro Benutzer, freigegebene Dienste, Hochladen sperren oder melden |
| Sandbox | Downloads auf eigenem CAPEv2-Server ausgeführt; Meldung, Sperre für alle Weiteren, Quarantäne |
| Vorfälle | Anzeichen pro Gerät zusammengefasst, Risiko 0 bis 100, Ablauf, Mail, Quarantäne |
| Zentrale Verwaltung | Policies per API auf mehrere Firewalls, Versionen, Rückkehr bei Verbindungsverlust |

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
| Echte OPNsense | automatisch nach jedem Bau, siehe TESTS.md; echte Clients im Praxistest |

### Größte Lücken, Stand 0.60

1. **Neues Phishing**: Listen kennen unter Website-Baukästen nur etwa jede sechste neue Seite. Seit 0.62 erkennt der HTML-Filter gefälschte Anmeldeseiten selbst. Offen: Fehlalarme im Alltag
   messen, mehr Marken, Seiten ohne Titel.
2. **Nachweis im Betrieb**: Dauertest über Tage, echte Hardware, echte Gegenstellen (CAPEv2, Entra ID, Microsoft 365, Switch mit 802.1X).
3. **Fehlalarme mit einem Klick beheben**: aus dem Ereignis-Log direkt eine Ausnahme machen, damit eine Testwoche brauchbare Zahlen liefert.
4. **Eigene Sicherheitsprüfung**: Dienste mit kaputten und bösartigen Eingaben, Rechte der API.
5. **DPI sperrt auf Wunsch bei Ausfall**, auch nur für einzelne Netze.
6. **Fingerabdrücke (JA4)** aus Suricata zum Erkennen von Programmen nutzen, als Hinweis, nicht als Beweis.

### Reihenfolge

1. **Betrieb** – gebaut: Abgleich bei Hochverfügbarkeit samt Abschalten, frühere Versionen
   (`bergfried-rollback`), Stückliste (SBOM). Zwei OPNsense mit CARP laufen im automatischen Test. Offen: echte Hardware.
2. **Application Control im Datenpfad** – gebaut (`ipfw divert` statt `divert-to` von pf, Gründe in
   ARCHITEKTUR.md), abschaltbar und zunächst aus. Offen: Praxistest, danach Voreinstellung überdenken; über
   2,5 Gbit/s entschiedene Verbindungen am Daemon vorbeileiten (Prototyp: `ipfw table type flow`).
3. **Berichte per Mail** und **Verhaltensanalyse** (Beaconing, DNS-Tunnel, DGA) – gebaut. Offen: Praxistest,
   vor allem die Zahl der Fehlalarme.
4. **WAF für eigene Webserver** (`os-bergfried-waf`) – gebaut: [Coraza](https://github.com/corazawaf/coraza) mit dem OWASP
   Core Rule Set vor dem Reverse Proxy, Ausnahmen mit einem Klick. Auch gebaut: Prüfung der Antworten,
   Anmeldung vor der Seite (ZTNA). Offen: Praxistest.
5. **Geräteerkennung** – gebaut: Name, Hersteller, Meldung bei neuen Geräten, Policies für einzelne Geräte
   (`device:`), Arten wie Kameras und Drucker (`device:*camera`). Freigabe neuer Geräte,
   vorher nur eingeschränkter Zugang.

Die frühere Betriebsart des IPS im entschlüsselten Verkehr (nur lauschen) steckt noch in
`mirror.rs` und entfällt nach dem Praxistest.

Bewusst nicht geplant ist eine neue gemeinsame Engine für alle Prüfungen: Squid reicht den Verkehr
schon nacheinander an URL-Regeln, ClamAV/YARA und Suricata weiter, `lib/health.py` zeigt den
Zustand an einer Stelle.

## Danach

| Thema | Weg | Aufwand |
|---|---|---|
| Weitere Sprachen der Oberfläche | Englisch und Deutsch sind vollständig, der Weg für weitere steht in ARCHITEKTUR.md. Offen: Menüs, Auswahlwerte und Meldungen der Prüfungen | klein |
| Tiefere Verkehrsanalyse | Zeek optional auf einem Spiegelport | mittel |
| Identity | 802.1X ist gebaut; offen ist ein Terminalserver-Agent | mittel |
| NAC, Gerätezustand | gebaut: 802.1X mit os-freeradius, Zustand der Computer aus Wazuh, Client-Zertifikate für ZTNA | – |
| Sandbox | gebaut: eigener CAPEv2-Server, auf Wunsch wartet der Browser auf das Ergebnis | – |
| CASB | gebaut: Regeln im Webverkehr, Microsoft 365 und Google Workspace über die Schnittstelle (nur lesend) | – |
| Verwaltung | gebaut: Verteilung, ein Log für alle Firewalls, Versionen mit Zurückgehen, Prüfbericht. Beschreibung der API: API.md | – |
| Web Application Firewall | gebaut: Antworten der Webseiten prüfen | – |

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
| WAF | ja | einfach, sonst FortiWeb | ja |
| Sandbox | ja, Cloud | ja | ja, mit eigenem CAPEv2-Server; auf Wunsch wartet der Browser auf das Ergebnis |
| DLP | in E-Mails | ja | ja, in Uploads |
| ZTNA | ja | ja | ja, für Webseiten; Gerät über Zertifikat |
| Kontrolle von Cloud-Diensten (CASB) | Übersicht | ja | ja, Nutzung und Hochladen im entschlüsselten Verkehr, dazu Microsoft 365 und Google Workspace über die Schnittstelle (nur lesend) |
| YouTube nach Kanal filtern | – | ja | ja, im Browser; nicht in der App |
| Datenkontingente pro Benutzer | ja | – | ja, pro Benutzer und Gerät, dazu Zeit pro Anwendung |
| NAC mit 802.1X | – | FortiNAC | ja, mit os-freeradius |
| Zustand der Computer in Policies | Security Heartbeat | FortiClient/EMS | ja, aus Wazuh |
| Mailschutz | ja | ja | nicht geplant, dafür gibt es eigene Gateways |
| Zentrale Verwaltung | ja, Cloud | FortiManager | ja, für Policies und Schutzeinstellungen, mit einem gemeinsamen Ereignis-Log |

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
