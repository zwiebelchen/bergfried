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
| IPS im entschlüsselten Verkehr | zweite Suricata sieht den Klartext von Squid, bricht Übertragungen ab |
| YARA | YARA Forge und eigene Regeln über ClamAV |
| MISP | Adressen, Domains, Datei-Hashes; Sightings |
| HTML-Filter | Werbung, Cookie-Hinweise, YouTube (experimentell) |

## Als Nächstes

Erst zuverlässig, dann mehr Funktionen.

1. **Ausfallverhalten und echter Funktionsstatus** – gebaut: Prüfung jede Minute, Meldung bei
   Ausfall, Wahl „sperren oder durchlassen“ pro Schutz. Offen: Praxistest.
2. **IPS im entschlüsselten Verkehr, das wartet.** Heute kann eine einzelne Anfrage durchgehen, bevor das
   Urteil da ist. Suricata meldet nur Treffer, nie „sauber“; auf eine Antwort zu warten geht
   also nicht. Weg: Der Klartext läuft *durch* Suricata im IPS-Modus (divert); was hinten
   herauskommt, ist freigegeben. Anfragen und normale Seiten ganz, bei großen Dateien wird das
   letzte Stück zurückgehalten, Streams laufend. Zuerst ein Prototyp in der FreeBSD-VM mit Messung
   der Verzögerung.
3. **Application Control im Datenpfad.** Namen sperren DNS und Suricata (IPS-Modus) schon
   heute vor der Verbindung; Protokolle erkennt nDPI nur an einer Kopie. Weg:
   `bergfried-dpid` bekommt die ersten Pakete über `divert-to` von pf und hält sie bis zur
   Entscheidung. pf verwirft umgeleitete Pakete, wenn niemand zuhört: Ein Wächter muss die
   Umleitung dann sofort entfernen.
4. **Betrieb**: Verhalten bei Hochverfügbarkeit, Lasttests, Rückkehr zur vorigen Version,
   Stückliste der Software (SBOM).
5. **Berichte per Mail** aus dem Ereignis-Log, täglich oder wöchentlich.
6. **Verhaltensanalyse**: regelmäßige Verbindungen (Beaconing) und DNS-Tunnel aus den
   vorhandenen Logs erkennen.
7. **Geräteerkennung** aus DHCP und Hersteller der MAC-Adresse, danach `device:` als
   Selektor in Policies (Grundlage für NAC).

Parallel zu allem: Praxistest auf echten Firewalls.

## Danach

| Thema | Weg | Aufwand |
|---|---|---|
| Sandbox | CAPEv2 auf eigenem Server; ICAP-Dienst reicht unbekannte Dateien weiter. Die Datei wird nicht aufgehalten, der Client kommt nach dem Befund in Quarantäne | groß |
| Tiefere Verkehrsanalyse | Zeek optional auf einem Spiegelport | mittel |
| Identity | mehrere Domänen, RADIUS-Accounting (deckt 802.1X ab), Entra ID über OIDC am Captive Portal, Terminalserver-Agent | je mittel |
| DLP | Muster (IBAN, Kreditkarten mit Prüfziffer, Schlüsselwörter, Fingerabdrücke eigener Dokumente) in Uploads, die `bergfried-icapd` schon sieht. Text aus Office und PDF braucht einen eigenen, abgeschotteten Prozess | mittel |
| Zentrale Verwaltung | Policies und Objekte per API auf mehrere Firewalls verteilen, Stände in Git (Rollback, Audit); für große Umgebungen zusätzlich OPNsense-API und Ansible | groß |
| ZTNA / NAC | NAC: 802.1X mit FreeRADIUS (os-freeradius), Zuordnung der Adressen über RADIUS-Accounting. ZTNA: Veröffentlichung interner Dienste hinter Anmeldung (OIDC) am Reverse Proxy, Gerätezustand über Zertifikat | groß |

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
