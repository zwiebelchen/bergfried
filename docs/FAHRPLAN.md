# Fahrplan zur NGFW

Stand: Dezember 2026. Nur Open Source, Originalsoftware unverändert.
„Fertig“ heißt: gebaut und automatisch getestet. Auf einer echten OPNsense
erprobt ist davon nur, was die README nennt.

## Fertig in diesem Schritt

| Thema | Umsetzung |
|---|---|
| Application Awareness | 146 Apps, `dpi:unknown`, Beobachten ohne Sperren, Bandbreite pro App |
| Routing nach App / SD-WAN | Gateway oder Gateway-Gruppe pro Policy, Adressen aus dem DNS gelernt |
| MISP | Adressen, Domains, Datei-Hashes |
| HTML-Filter | Werbung, Cookie-Hinweise, YouTube (experimentell) |

## Als Nächstes

1. **Praxistest** von TLS-Inspection, HTML-Filter, Routing und MISP.
2. **App-Übersicht**: Dashboard mit Anwendungen pro Client und einer Liste
   häufiger Namen, die zu keiner App gehören (Kandidaten für den Katalog).
3. **IPS pro Policy**: Profile (Clients, Server, DMZ) als Suricata-Regeln mit
   Quell- und Zielnetz; Benutzer, Gruppen und Länder über dieselben Tabellen
   wie bisher. „Virtual Patching“ ist ein Profil mit den CVE-Regeln von ET Open.
4. **YARA**: über ClamAV, das YARA-Regeln selbst lädt. Kein neuer Dienst nötig,
   ClamAV unterstützt aber nicht den ganzen Sprachumfang.
5. **MISP-Sightings**: Treffer an MISP zurückmelden (abschaltbar).
6. **URL-Regeln und SafeSearch** über `bergfried-icapd`.

## Danach

| Thema | Weg | Aufwand |
|---|---|---|
| Sandbox | CAPEv2 auf eigenem Server; ICAP-Dienst reicht unbekannte Dateien weiter. Die Datei wird nicht aufgehalten, der Client kommt nach dem Befund in Quarantäne | groß |
| Verhaltensanalyse, C2 | regelmäßige Verbindungen (Beaconing) und DNS-Tunnel aus dem Ereignis-Log erkennen; Zeek optional auf einem Spiegelport | mittel |
| IPS in entschlüsseltem Verkehr | Squid kann den Klartext nicht an Suricata geben. Ersatz: Muster in `bergfried-icapd` | mittel |
| Identity | mehrere Domänen, RADIUS-Accounting (deckt 802.1X ab), Entra ID über OIDC am Captive Portal, Terminalserver-Agent | je mittel |
| Geräteerkennung | DHCP-Fingerabdruck und Hersteller der MAC-Adresse | mittel |
| Berichte per Mail | aus dem Ereignis-Log, täglich oder wöchentlich | klein |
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
