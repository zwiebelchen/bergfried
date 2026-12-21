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
# 1. git installieren (einmalig)
pkg install -y git

# 2. Repo holen
git clone https://github.com/zwiebelchen/bergfried /root/bergfried
cd /root/bergfried

# 3. Bauen und installieren (holt einmalig opnsense/plugins + core nach work/)
sh tools/build.sh --install security/bergfried security/geoblock security/bergfried-webfilter security/bergfried-appcontrol security/bergfried-encdns
```

Danach die Seite im Browser neu laden; die Menüpunkte erscheinen unter
*Firewall ▸ GeoBlock* und *Firewall ▸ Bergfried*.

**Aktualisieren:**

```sh
cd /root/bergfried && git pull
sh tools/build.sh --install security/bergfried security/geoblock security/bergfried-webfilter security/bergfried-appcontrol security/bergfried-encdns
```

**Entfernen:** `pkg delete os-bergfried os-geoblock os-bergfried-webfilter os-bergfried-appcontrol os-bergfried-encdns`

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

Es sollten `os-bergfried` und `os-geoblock` erscheinen.

**8. Installieren:** in der GUI *System ▸ Firmware ▸ Plugins* (eventuell
einmal *Check for updates* klicken) – oder in der Shell:

```sh
pkg install -y os-bergfried os-geoblock os-bergfried-webfilter os-bergfried-appcontrol os-bergfried-encdns
```

**Aktualisieren:** Neue Versionen kommen über *System ▸ Firmware ▸ Updates*
bzw. `pkg upgrade`.

**Quelle wieder entfernen:** `rm /usr/local/etc/pkg/repos/bergfried.conf`

---

## Erster Test

1. *Firewall ▸ GeoBlock*: einschalten, **Apply**. Beim ersten Apply werden
   die Länderdaten geladen (einmalig, danach höchstens alle 24 Stunden).
2. *Firewall ▸ Bergfried ▸ Settings*: **Enable Bergfried**.
3. *Firewall ▸ Bergfried ▸ Policies* ▸ **+**:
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

1. *Firewall ▸ Bergfried ▸ Settings*: **Enable Bergfried**; falls ein
   AdGuard Home/Windows-DNS vor Unbound hängt, dessen IP bei *DNS forwarders*.
2. *Firewall ▸ Bergfried ▸ Ad blocking*: **Block ads and trackers**, Stufe
   *Normal*, bei Bedarf Extras (Pop-ups, Fake-Shops, Bedrohungen).
3. **Apply**. Die Listen werden beim ersten Mal geladen (einige Sekunden),
   danach zeigt der Reiter die Zahl der blockierten Domains.
4. Test vom Client: `nslookup doubleclick.net` → `0.0.0.0`.
5. Geht eine Seite nicht mehr: Domain unter *Allowed domains* eintragen,
   **Apply**. Welche Domain blockiert wurde, zeigt *Reporting ▸ Unbound DNS*.

## Anwendungen sperren

Voraussetzung: `os-bergfried-appcontrol`, Clients nutzen Unbound als DNS.

1. *Firewall ▸ Bergfried ▸ Applications*: Kacheln anklicken (rot = gesperrt),
   bei *Apply to* optional ein Netz oder Alias, z. B. nur das Kinder-WLAN.
2. **Apply**.
3. Test vom Client: `nslookup www.tiktok.com` → `0.0.0.0`, wenn TikTok
   gesperrt ist.

**Zusätzlich über TLS/QUIC sperren** (wirkt auch, wenn ein Gerät einen anderen
DNS-Server nutzt):

1. *Services ▸ Intrusion Detection ▸ Administration*: **Enabled**, Modus
   **IPS (netmap)**, Interfaces: die internen (z. B. LAN). Apply.
2. *Firewall ▸ Bergfried ▸ Settings*: **TLS/QUIC layer (Suricata)**. Apply.
3. In der Policy-Liste zeigt die Spalte *Entries* jetzt `dns` und `sni`.
   Die Regeln stehen unter *Services ▸ Intrusion Detection ▸ Rules*
   (Regelsatz `bergfried.rules`), Treffer unter *Alerts*.

Noch offen: Apps mit verschlüsseltem Client-Hello (ECH) – dafür kommt die
QUIC/ECH/DoH-Kontrolle.

## Verschlüsseltes DNS (DoT, DoH, DoQ)

Voraussetzung: `os-bergfried-encdns` (installiert dnsdist mit), ein
Server-Zertifikat für den Hostnamen der Firewall, z. B. über das ACME-Plugin.

1. *Services ▸ Unbound DNS ▸ Encrypted DNS (DoT/DoH/DoQ)*: **Enable**,
   Interfaces (z. B. LAN), Zertifikat wählen, Protokolle und Ports prüfen
   (DoT 853/tcp, DoH 4443/tcp und /udp, DoQ 853/udp). **Apply**.
2. Unten zeigt die Seite die Adressen für die Clients, z. B.
   - Android: *Einstellungen ▸ Netzwerk ▸ Privates DNS*: nur den Hostnamen
   - Browser/Windows 11: `https://<hostname>:4443/dns-query`
   - DoQ-Clients: `quic://<hostname>`
3. Test: `kdig +tls @<hostname> example.com` bzw.
   `dig +https=/dns-query -p 4443 @<hostname> example.com`.
4. Im Dashboard erscheinen die Clients mit ihrer eigenen IP; Werbefilter und
   App-Sperren gelten auch für verschlüsseltes DNS.

## Webfilter-Kategorien

*Policies* ▸ **+**: Action *Block*, Traffic *Outbound*, Interfaces *LAN*,
Local network z. B. `lan` oder ein Alias, Selection z. B.
*Category: Gambling/Casino games*. Kategorien und Werbelisten lassen sich in
einer Policy kombinieren.

Bei Problemen: *System ▸ Log Files ▸ General* (Einträge von `bergfried`) und
`configctl bergfried status`.
