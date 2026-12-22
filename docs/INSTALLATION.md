# Bergfried auf OPNsense installieren

Es gibt zwei Wege:

- **A – Direkt aus dem Git-Repo bauen.** Schnell zum Ausprobieren, ideal auf
  einer Test-Firewall.
- **B – GitHub als Paketquelle.** GitHub baut bei jedem Push fertige Pakete
  und stellt sie als pkg-Repository bereit. Die Plugins lassen sich dann wie
  normale OPNsense-Plugins installieren und aktualisieren.

> Bergfried ist in Entwicklung. Bitte zuerst auf einer Test-Firewall
> ausprobieren (z. B. eine OPNsense-VM in Proxmox).

Voraussetzung für beide Wege: OPNsense 26.7 und SSH-Zugang als root
(*System ▸ Settings ▸ Administration ▸ Secure Shell*). Nach dem Login im Menü
**8) Shell** wählen.

---

## A – Direkt aus dem Git-Repo bauen

```sh
# 1. Werkzeuge installieren (einmalig; autoconf … gmake nur für os-bergfried-dpi, rust für os-bergfried-htmlfilter, go für os-bergfried-waf)
pkg install -y git autoconf automake libtool pkgconf gmake rust go
pkg install -y os-squid os-c-icap os-clamav   # für os-bergfried-tls, -htmlfilter und -yara

# 2. Repo holen
git clone https://github.com/zwiebelchen/bergfried /root/bergfried
cd /root/bergfried

# 3. Bauen und installieren (holt einmalig opnsense/plugins + core nach work/)
sh tools/build.sh --install security/bergfried security/geoblock security/bergfried-webfilter security/bergfried-appcontrol security/bergfried-encdns security/bergfried-dpi security/bergfried-tls security/bergfried-identity security/bergfried-htmlfilter security/bergfried-misp security/bergfried-yara security/bergfried-waf
```

`os-bergfried-dnsdist` fehlt hier absichtlich: Es braucht das dnsdist-Paket
aus dem Bergfried-Repo (Weg B).

Danach die Seite im Browser neu laden; die Menüpunkte erscheinen unter
*Firewall ▸ GeoBlock* und *Firewall ▸ Bergfried*.

**Aktualisieren:**

```sh
cd /root/bergfried && git pull
sh tools/build.sh --install security/bergfried security/geoblock security/bergfried-webfilter security/bergfried-appcontrol security/bergfried-encdns security/bergfried-dpi security/bergfried-tls security/bergfried-identity security/bergfried-htmlfilter security/bergfried-misp security/bergfried-yara security/bergfried-waf
```

**Entfernen:** `pkg delete os-bergfried os-geoblock os-bergfried-webfilter os-bergfried-appcontrol os-bergfried-encdns os-bergfried-dnsdist os-bergfried-dpi os-bergfried-tls os-bergfried-identity os-bergfried-htmlfilter os-bergfried-misp os-bergfried-yara os-bergfried-waf`

---

## B – GitHub als Paketquelle

Ja, das geht: Ein pkg-Repository besteht nur aus statischen Dateien. Der
Workflow `.github/workflows/packages.yml` baut die Pakete in einer
FreeBSD-15.1-VM, signiert sie und veröffentlicht sie über GitHub Pages unter
`https://zwiebelchen.github.io/bergfried/repo`.

### Einmalig im GitHub-Repo

**1. Signaturschlüssel erzeugen.** Am einfachsten direkt auf der OPNsense
(Shell):

```sh
openssl genrsa -out /root/bergfried.key 4096
openssl rsa -in /root/bergfried.key -pubout -out /usr/local/etc/ssl/bergfried.pub
cat /root/bergfried.key
```

Die Ausgabe von `cat` (inklusive der Zeilen `-----BEGIN …` und `-----END …`)
kopieren.

**2. Privaten Schlüssel als Secret hinterlegen.** Im GitHub-Repo:
*Settings ▸ Secrets and variables ▸ Actions ▸ New repository secret*
- Name: `PKG_SIGNING_KEY`
- Secret: den kopierten Schlüssel einfügen ▸ *Add secret*

Danach den privaten Schlüssel auf der Firewall löschen (vorher sicher
aufbewahren, z. B. im Passwortmanager):

```sh
rm /root/bergfried.key
```

**3. Öffentlichen Schlüssel ins Repo legen** (damit auch andere Firewalls
ihn bekommen): im Repo *Add file ▸ Create new file*, Name
`keys/bergfried.pub`, Inhalt von `cat /usr/local/etc/ssl/bergfried.pub`
einfügen, *Commit changes*.

**4. GitHub Pages einschalten:** *Settings ▸ Pages ▸ Build and deployment ▸
Source:* **GitHub Actions**.

**5. Ersten Build starten:** *Actions ▸ packages ▸ Run workflow ▸ Run
workflow*. Nach einigen Minuten sind alle drei Jobs (test, build, deploy)
grün. Unter `https://zwiebelchen.github.io/bergfried/` steht dann eine Liste
der Pakete.

Ab jetzt baut jeder Push auf `main` automatisch neue Pakete.

### Auf jeder OPNsense

**6. Paketquelle eintragen** (Shell):

```sh
cat > /usr/local/etc/pkg/repos/bergfried.conf <<'EOF'
bergfried: {
  url: "https://zwiebelchen.github.io/bergfried/repo",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/ssl/bergfried.pub",
  enabled: yes
}
EOF
```

Auf einer weiteren Firewall vorher den öffentlichen Schlüssel holen:

```sh
fetch -o /usr/local/etc/ssl/bergfried.pub \
    https://raw.githubusercontent.com/zwiebelchen/bergfried/main/keys/bergfried.pub
```

**7. Testen, ob die Quelle funktioniert:**

```sh
pkg update -f
pkg search -r bergfried os-
```

Es sollten alle Bergfried-Pakete und `os-geoblock` erscheinen.

**8. Installieren:** in der GUI *System ▸ Firmware ▸ Plugins* (eventuell
einmal *Check for updates* klicken) – oder in der Shell:

```sh
pkg install -y os-bergfried-suite
```

Das Gesamtpaket installiert alle Plugins. Einzeln geht es auch:

```sh
pkg install -y os-bergfried os-geoblock os-bergfried-webfilter os-bergfried-appcontrol os-bergfried-encdns os-bergfried-dnsdist os-bergfried-dpi os-bergfried-tls os-bergfried-identity os-bergfried-htmlfilter os-bergfried-misp os-bergfried-yara os-bergfried-waf
```

Nur `os-bergfried` ist Pflicht; die anderen Pakete nach Bedarf.
`os-bergfried-dnsdist` bringt dnsdist und dessen Bibliotheken aus dem
Bergfried-Repo mit, die übrigen Bibliotheken kommen aus dem OPNsense-Repo.

**Aktualisieren:** Neue Versionen kommen über *System ▸ Firmware ▸ Updates*
bzw. `pkg upgrade`.

**Quelle wieder entfernen:** `rm /usr/local/etc/pkg/repos/bergfried.conf`

---

## Erster Test

1. *Firewall ▸ GeoBlock*: einschalten, **Apply**. Beim ersten Apply werden
   die Länderdaten geladen (einmalig, danach höchstens alle 24 Stunden).
2. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Settings*: **Enable Bergfried**.
3. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Policies* ▸ **+**:
   - Action: *Block*
   - Traffic: *Inbound (selection to local network)*
   - Interfaces: *WAN*
   - Selection: z. B. *Country: China*
   - Log: an
4. **Apply**. In der Spalte *Entries* steht die Zahl der Netze; ein gelbes
   Warndreieck zeigt per Tooltip, was nicht durchgesetzt wird.
5. Kontrolle in der Shell:

   ```sh
   cat /var/db/bergfried/status.json
   pfctl -sr | grep -i bergfried        # die erzeugte Regel
   pfctl -sT | grep bergfried            # die Tabelle(n)
   ```

6. Treffer erscheinen unter *Firewall ▸ Log Files ▸ Live View* mit dem Label
   „Bergfried: …“.

## Werbefilter

Voraussetzung: `os-bergfried-webfilter` ist installiert, und die Clients
nutzen Unbound auf der OPNsense als DNS (direkt oder über einen Forwarder).

1. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Settings*: **Enable Bergfried**; falls ein
   AdGuard Home/Windows-DNS vor Unbound hängt, dessen IP bei *DNS forwarders*.
2. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Ad blocking*: **Block ads and trackers**, Stufe
   *Normal*, bei Bedarf Extras (Pop-ups, Fake-Shops, Bedrohungen).
3. **Apply**. Die Listen werden beim ersten Mal geladen (einige Sekunden).
   Oben im Reiter steht dann grün „Active: … domains blocked“. Grau „Off“
   heißt aus, gelb „Switched on, but not applied yet“ heißt: noch **Apply**
   drücken. Der Reiter pflegt die Policy „Ad blocking“ in der Policy-Liste;
   ihr Haken *Enabled* ist derselbe Schalter.
4. Test vom Client: `nslookup doubleclick.net` → `0.0.0.0`.
5. Geht eine Seite nicht mehr: Domain unter *Allowed domains* eintragen,
   **Apply**. Welche Domain blockiert wurde, zeigt *Reporting ▸ Unbound DNS*.

## Anwendungen sperren

Voraussetzung: `os-bergfried-appcontrol`, Clients nutzen Unbound als DNS.

1. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Applications*: Kacheln anklicken (rot = gesperrt),
   bei *Apply to* optional ein Netz oder Alias, z. B. nur das Kinder-WLAN.
2. **Apply**.
3. Test vom Client: `nslookup www.tiktok.com` → `0.0.0.0`, wenn TikTok
   gesperrt ist.

Die Policy der Kacheln („Blocked applications“) gilt für alle internen
Schnittstellen einschließlich OpenVPN und WireGuard. Telegram sperrt
zusätzlich pf über die offizielle Netzliste, weil die App DNS nicht braucht.
Nach dem Wechsel auf Version 0.15 einmal eine Kachel umschalten und
**Apply** – alte Policies auf „Loopback“ werden dabei korrigiert.

**Zusätzlich über TLS/QUIC sperren** (wirkt auch, wenn ein Gerät einen anderen
DNS-Server nutzt):

1. *Services ▸ Intrusion Detection ▸ Administration*: **Enabled**, Modus
   **IPS (netmap)**, Interfaces: die internen (z. B. LAN). Apply.
2. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Settings*: **TLS/QUIC layer (Suricata)**. Apply.
3. In der Policy-Liste zeigt die Spalte *Entries* jetzt `dns` und `sni`.
   Die Regeln stehen unter *Services ▸ Intrusion Detection ▸ Rules*
   (Regelsatz `bergfried.rules`), Treffer unter *Alerts*.

Apps, die einen eigenen DNS-Server nutzen, fängt die
[DNS-Erzwingung](#dns-erzwingen) ab.

## Verschlüsseltes DNS (DoT, DoH)

Voraussetzung: `os-bergfried-encdns` (keine weiteren Pakete, Unbound
antwortet selbst), ein Server-Zertifikat für den Hostnamen der Firewall,
z. B. über das ACME-Plugin.

1. *Services ▸ Unbound DNS ▸ Encrypted DNS (DoT/DoH)*: **Enable**,
   Interfaces (z. B. LAN), Zertifikat wählen, Protokolle und Ports prüfen
   (DoT 853/tcp, DoH 4443/tcp). **Apply** – Unbound startet dabei neu. Startet
   er mit den neuen Optionen nicht, werden sie zurückgenommen und die Seite
   meldet den Fehler.
2. Unten zeigt die Seite die Adressen für die Clients, z. B.
   - Android: *Einstellungen ▸ Netzwerk ▸ Privates DNS*: nur den Hostnamen
   - Browser/Windows 11: `https://<hostname>:4443/dns-query`
3. Test: `kdig +tls @<hostname> example.com` bzw.
   `dig +https=/dns-query -p 4443 @<hostname> example.com`.
4. Im Dashboard erscheinen die Clients mit ihrer eigenen IP; Werbefilter und
   App-Sperren gelten auch für verschlüsseltes DNS.

**DoQ und DoH über HTTP/3:** `os-bergfried-dnsdist` installieren, danach
zeigt dieselbe Seite die Schalter *DNS over QUIC* (UDP 853) und *DoH over
HTTP/3* (UDP auf dem DoH-Port). **Apply** startet dnsdist; der Status steht
neben „QUIC (dnsdist)“. Test: `kdig +quic @<hostname> example.com`.
Hinweis: Unbound beantwortet DoH nur über HTTP/2 und kündigt HTTP/3 nicht an,
DoH3 nutzen also nur Clients, bei denen es fest eingestellt ist.

## DNS erzwingen

Voraussetzung: Unbound ist der DNS-Server der Firewall; für DoH-Listen
`os-bergfried-webfilter`.

1. *Firewall ▸ Bergfried ▸ Policies*, Reiter *DNS enforcement*: **Enforce
   the own DNS**, Interfaces der Clients (z. B. LAN, Gäste, OpenVPN – nicht WAN), Ausnahmen (z. B. ein interner
   DNS-Server oder Domänencontroller, der selbst nach außen auflöst).
2. Optionen prüfen (DNS umleiten, DoT sperren, DoH-Server sperren,
   Canary-Domains; QUIC nur bei Bedarf), **Apply**.
   **HTTPS-Records verwerfen (ECH)** braucht `os-bergfried-dnsdist`: umgeleitetes
   DNS läuft dann über dnsdist, das HTTPS-Records leer beantwortet. Test:
   `dig HTTPS cloudflare.com` vom Client → keine Antwort-Records.
3. Test vom Client: `nslookup example.com 8.8.8.8` antwortet trotzdem die
   Firewall (Werbe-Domains liefern `0.0.0.0`);
   `nslookup use-application-dns.net` → *Non-existent domain*.
4. Die erzeugten Regeln zeigen `pfctl -sn | grep -i bergfried` (Umleitung) und
   `pfctl -sr | grep -i bergfried` (Sperren).

## Deep Packet Inspection (nDPI)

1. `os-bergfried-dpi` installieren.
2. *Firewall ▸ Bergfried ▸ Deep packet inspection*: **Enable**, Modus
   *LGPL only* (in Firmen) oder *Full* (privat), Sperrdauer. **Apply**.
3. Policy anlegen, z. B. Block, Outbound, LAN, Selection
   *Protocol (DPI): BitTorrent* oder *Protocol category (DPI): VPN*.
   **Apply** – der Daemon startet nur, solange eine Policy DPI-Selektoren nutzt.
4. Die Seite zeigt erkannte Protokolle pro Client und gesperrte Verbindungen;
   „Unblock all addresses“ hebt alle Sperren auf.

## TLS-Inspection

1. `os-bergfried-tls` installieren (os-squid, os-c-icap und os-clamav kommen mit).
2. *Firewall ▸ Bergfried ▸ TLS inspection*: Interfaces wählen, zum Testen unter
   *Inspected networks* nur einen Test-Client eintragen.
3. **Set up TLS inspection now**: Rechtshinweise bestätigen, Malware-Prüfung nach
   Wunsch, **Set up**. Squid, SSL-Inspection und CA werden eingerichtet.
4. CA-Zertifikat herunterladen und auf dem Test-Client als vertrauenswürdige
   Stammzertifizierungsstelle installieren (Anleitung auf der Seite).
5. Test: Im Browser zeigt das Zertifikat einer normalen Seite die eigene CA
   als Aussteller, eine Bank-Seite das Original-Zertifikat.
6. Optional: *Block downloads* (z. B. Programme, Skripte, Office-Makros).
   Die Seite zeigt grün „Downloads are scanned for malware“, wenn die
   Malware-Prüfung läuft. Test mit der EICAR-Testdatei.

**Ausfall testen:** *Firewall ▸ Bergfried ▸ Overview*, Abschnitt „Does it really work?“ zeigt nach
einer Minute alle Prüfungen grün. Dann `configctl clamav stop`: Nach etwa fünf Minuten erscheint die
Meldung oben rechts, Downloads werden gesperrt (Vorgabe). `configctl clamav start` hebt es auf.

## HTML-Filter (Werbung, Cookie-Hinweise)

Voraussetzung: TLS-Inspection läuft auf dem Test-Client.

1. `os-bergfried-htmlfilter` installieren.
2. *Firewall ▸ Bergfried ▸ HTML filter*: **Enable**, **Apply**. Das erste Mal
   dauert länger, die Listen werden geladen. Status und Listen stehen unten.
3. Test: `https://www.heise.de` öffnen. Im Quelltext der Seite steht im Kopf ein
   `<link>` mit `/.bergfried-…`, der Cookie-Hinweis fehlt.
4. Funktioniert eine Seite nicht, sie unter *Never filter these sites* eintragen.
5. *Where it applies* zeigt den Test-Client als „filtered“. Ihn unter *Never filter these
   networks and devices* eintragen, **Apply**: nach einigen Sekunden fehlt der `<link>`.
6. *Answer cookie questions automatically* mit dem Test-Client als einzigem Gerät, dann
   `https://web.de` in einem neuen Inkognito-Fenster: die Frage verschwindet von selbst.
7. *YouTube advertisements* erst einschalten, wenn der Rest läuft. Die
   YouTube-App auf Handy und Fernseher akzeptiert die eigene CA nicht. Für diese
   Geräte unter *TLS inspection ▸ Never decrypt domains* `youtubei.googleapis.com`
   und `googlevideo.com` eintragen oder das Gerät ganz ausnehmen.

## Routing und Bandbreite pro Anwendung

1. *System ▸ Gateways ▸ Group*: Gruppe anlegen, z. B. WAN1 Tier 1, WAN2 Tier 2,
   *Trigger Level* „Packet Loss or High Latency“.
2. Für Bandbreite *Firewall ▸ Shaper ▸ Pipes*: z. B. „YouTube“ mit 5 Mbit/s,
   *Mask* leer (alle zusammen) oder „destination“ (pro Client beim Download).
   Die Beschreibung ist Pflicht, sonst erscheint die Pipe nicht zur Auswahl.
3. *Policies ▸ +*: Aktion *Pass*, *Outbound*, LAN, Auswahl z. B. Microsoft Teams,
   unter *Routing and bandwidth* das Gateway bzw. die Pipes wählen. **Apply**.
4. Test: Anwendung auf einem Client öffnen. Nach einigen Sekunden steigt die
   Zahl der Einträge nach dem nächsten Apply; live zeigt sie
   *Firewall ▸ Diagnostics ▸ Aliases* in der Tabelle `bergfried_…`, das Gateway
   *Firewall ▸ Diagnostics ▸ States*.

## MISP

1. In MISP einen Benutzer mit der Rolle *Read Only* und einen Auth key anlegen.
2. `os-bergfried-misp` installieren; *Firewall ▸ Bergfried ▸ MISP*: Adresse und
   Schlüssel eintragen, **Enable**, **Apply**. Die Seite zeigt die Anzahl der
   Einträge oder den Fehler. Bei eigener CA diese unter *System ▸ Trust ▸
   Authorities* eintragen.
3. Der *Bedrohungsschutz* nutzt die Daten von selbst, sobald er aktiv ist.
4. Optional *Report sightings*: Der MISP-Benutzer braucht eine Rolle mit dem Recht,
   Sightings anzulegen (nicht *Read Only*).

## Assistent

*Firewall ▸ Bergfried ▸ Setup assistant* führt durch die Einrichtung und lässt
sich jederzeit wieder öffnen (Grundschutz, Regeln für Gruppen, Benutzer, Länder,
verschlüsseltes DNS, MISP). Die folgenden und vorigen Abschnitte braucht nur, wer einzelne Teile von
Hand einrichten will.

## Security policies und IPS

1. *Policies*, Reiter *Security policies* ▸ **+**: Name, Interfaces, Netz bzw.
   *Users and groups*; Anwendungen hinzufügen und je Zeile die Aktion wählen.
   **Apply**.
2. IPS: Suricata unter *Services ▸ Intrusion Detection* im IPS-Modus auf diesen
   Interfaces einschalten. In der Policy *Profile* wählen, *Action* zuerst auf
   *Only report*. **Apply**.
3. Einige Tage *Events* ansehen, störende Regeln unter *Rules switched off*
   eintragen, dann auf *Block attacks* umstellen.
4. IPS für Benutzer oder Gruppen: nach dem ersten **Apply** Suricata einmal neu
   starten, danach wirken Anmeldungen ohne Neuladen der Regeln.
5. *SafeSearch*: Stufe wählen, **Apply** (Unbound startet neu). Test:
   `nslookup www.google.de` → `forcesafesearch.google.com`.
6. *URL rules*: TLS-Inspection und HTML-Filter müssen laufen. Test: eine gesperrte
   Adresse öffnen, es erscheint „Seite gesperrt“.
7. HA: unter *System ▸ High Availability* auch den Traffic Shaper synchronisieren.

## YARA

1. `os-bergfried-yara` installieren, Malware-Prüfung mit dem Knopf auf der Seite einrichten.
2. *Firewall ▸ Bergfried ▸ YARA*: **Use YARA rules**, **Apply**. Das erste Mal
   dauert einige Minuten.
3. Fehlalarme: Namen der Regel aus *Events* unter *Rules switched off* eintragen.

## Benutzer und Gruppen (Active Directory)

1. *System ▸ Access ▸ Servers*: einen LDAP-Server für das AD anlegen
   (Lese-Konto genügt), mit *System ▸ Access ▸ Tester* prüfen.
2. `os-bergfried-identity` installieren; *Firewall ▸ Bergfried ▸ Users*,
   Reiter *Settings*: **Enable**, LDAP-Server wählen, Dienstkonten unter
   *Ignore users* eintragen. **Apply**.
3. API-Benutzer für den Agenten: *System ▸ Access ▸ Users* ▸ neuer Benutzer
   (z. B. `bergfried-agent`), einziges Recht *Firewall: Bergfried: Users:
   domain controller agent*, API-Key erzeugen.
4. Reiter *Active Directory agent*: `bergfried-agent.ps1` herunterladen und
   auf jedem Domänencontroller als Administrator ausführen, erst zum Testen:

   ```powershell
   powershell -ExecutionPolicy Bypass -File bergfried-agent.ps1 -Test
   ```

   dann installieren (HA: beide Knoten angeben):

   ```powershell
   powershell -ExecutionPolicy Bypass -File bergfried-agent.ps1 -Install -Firewall https://firewall.example.com -ApiKey KEY -ApiSecret SECRET
   ```

5. Nach der nächsten Anmeldung eines Benutzers erscheint er unter *Logged on
   users*. In einer Policy unter *Users and groups* z. B. `group:Marketing`
   eintragen, **Apply**.

Log des Agenten: `C:\ProgramData\Bergfried\agent.log`.

**Lokale Benutzer (VPN, Captive Portal):** `os-bergfried-identity`
installieren, *Firewall ▸ Bergfried ▸ Users*, Reiter
*Settings*: **Enable** und **Local users (VPN, captive portal)** (LDAP-Server
darf leer bleiben), **Apply**. Verbundene Benutzer erscheinen innerhalb einer
Minute unter *Logged on users* (Spalte „Source“: OpenVPN, IPsec, Captive
portal). In Policies `user:max` oder `group:VPN-Kinder` (Gruppe aus *System ▸
Access ▸ Groups*) eintragen. Bei OpenVPN zählt der Benutzername der Anmeldung,
ohne Passwortabfrage der Name im Zertifikat.

## Zeitpläne

*Firewall ▸ Schedules*: Zeitplan anlegen (z. B. Mo–Fr 8–17 Uhr), dann in der
Policy unter *Schedule* auswählen. Außerhalb der Zeiten zeigt die Policy-Liste
ein Uhr-Symbol; umgeschaltet wird spätestens nach 15 Minuten.

## Bedrohungsschutz und Quarantäne

Voraussetzung: `os-bergfried-webfilter`.

1. *Firewall ▸ Bergfried ▸ Policies*, Reiter *Threat protection*: **Block known
   threats**, *From the internet on* = WAN, *Protect clients on* = LAN (und
   weitere interne Netze), Listen auswählen.
2. Optional **Quarantine infected clients**: Interfaces (LAN …), Auslöser,
   Dauer, Ausnahmen (Server, Domänencontroller). **Apply**.
3. Treffer stehen unter *Firewall ▸ Bergfried ▸ Events*; isolierte Clients
   unten im Reiter *Threat protection*, mit „Release“ zum Freigeben.

## Ereignis-Log, SIEM

*Firewall ▸ Bergfried ▸ Events* füllt sich von selbst (Cron, jede Minute).
Aufbewahrung und Syslog unter Reiter *Settings*, Abschnitt *Event log*.
Weiterleiten an ein SIEM: *System ▸ Settings ▸ Logging ▸ Remote* ▸ **+**,
Ziel eintragen, bei *Applications* „bergfried“ wählen.

## Selbsttest

Reiter *Settings* ▸ **Run self test**. Rote Einträge nennen, was fehlt (z. B.
„Unbound is not running“ oder „pf rules not loaded“); gelbe sind Hinweise.
In der Shell: `configctl bergfried selftest`.

## Webfilter-Kategorien

Reiter *Policies* ▸ **+**: Action *Block*, Traffic *Outbound*, Interfaces *LAN*,
Local network z. B. `lan` oder ein Alias, Selection z. B.
*Category: Gambling/Casino games*. Kategorien und Werbelisten lassen sich in
einer Policy kombinieren.

Bei Problemen: *System ▸ Log Files ▸ General* (Einträge von `bergfried`) und
`configctl bergfried status`.
