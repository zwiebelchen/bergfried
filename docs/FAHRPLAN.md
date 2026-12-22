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
| YARA | YARA Forge und eigene Regeln über ClamAV |
| MISP | Adressen, Domains, Datei-Hashes; Sightings |
| HTML-Filter | Werbung, Cookie-Hinweise, YouTube (experimentell) |

## Als Nächstes

1. **Praxistest** aller neuen Funktionen, zuerst Security policies und IPS.
2. **Berichte per Mail** aus dem Ereignis-Log, täglich oder wöchentlich.
3. **Verhaltensanalyse**: regelmäßige Verbindungen (Beaconing) und DNS-Tunnel aus den
   vorhandenen Logs erkennen.
4. **Geräteerkennung** aus DHCP und Hersteller der MAC-Adresse.

## Danach

| Thema | Weg | Aufwand |
|---|---|---|
| Sandbox | CAPEv2 auf eigenem Server; ICAP-Dienst reicht unbekannte Dateien weiter. Die Datei wird nicht aufgehalten, der Client kommt nach dem Befund in Quarantäne | groß |
| Tiefere Verkehrsanalyse | Zeek optional auf einem Spiegelport | mittel |
| IPS in entschlüsseltem Verkehr | Squid kann den Klartext nicht an Suricata geben. Ersatz: Muster in `bergfried-icapd` | mittel |
| Identity | mehrere Domänen, RADIUS-Accounting (deckt 802.1X ab), Entra ID über OIDC am Captive Portal, Terminalserver-Agent | je mittel |
| Zentrale Verwaltung | Policies und Objekte per API auf mehrere Firewalls verteilen, Stände in Git (Rollback, Audit); für große Umgebungen zusätzlich OPNsense-API und Ansible | groß |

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
