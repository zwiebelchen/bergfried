# Tests und Ergebnisse

Stand: 30. Dezember 2026, `os-bergfried` 0.82; auf der echten OPNsense zuletzt 0.82: alle vier Teile vollständig bestanden, 894 Prüfungen (Commit `a10fb9f`); zuvor 0.78: alle vier Teile vollständig bestanden; zuvor 0.70: alle vier Teile vollständig bestanden (Hauptteil, Zusatzfunktionen, Verbund, Ausfälle), auch die Ausnahmen aus dem Ereignis-Log und der DPI-Dienst ohne Rechte. Dieses Dokument trennt streng, was auf einer **echten OPNsense** lief, was nur **automatisch**
geprüft ist und was **offen** ist. Tests für Ihre eigenen Geräte stehen im letzten Kapitel des Handbuchs.

## 1. Auf einer echten OPNsense

Firewall mit OPNsense 26.7, 4 GB Speicher, ein Android-Handy über OpenVPN (10.10.12.0/24). Quelle: Seite *Overview* vom 23.12.2026, 10:57 Uhr,
mit einer Version vor 0.39.

| Schutz | Ergebnis |
|---|---|
| TLS-Inspection | arbeitet, 5.881 Pakete umgeleitet |
| HTML-Filter | arbeitet; 5 Seiten gefiltert, 2 Werbe-Anfragen gesperrt in sechs Minuten |
| IPS im entschlüsselten Verkehr | arbeitet, 12.576 Regeln, Testanfrage gefunden |
| Verschlüsseltes DNS, dnsdist | arbeiten |
| DNS-Policies (Unbound), TLS/QUIC-Schicht, Suricata | arbeiten (29.067 Regeln) |
| Werbefilter, 3 gesperrte Anwendungen, DNS-Erzwingung, bekannte Angreifer | aktiv für das VPN-Netz |
| Benutzer | Anmeldung über OpenVPN erkannt |

Speicher dabei: 3.476 von 4.045 MB. Das ist zu knapp, siehe *Speicher sparen* im Handbuch. Die größten Dienste (*Activity*, Spalte RES, 11:04 Uhr):
Suricata von OPNsense 858 MB, Unbound 629 MB, zweite Suricata 147 MB, Squid 46 MB, dnsdist 46 MB.

## 2. Automatisch auf einer echten OPNsense

**Maßgeblich ist der Bericht jedes Laufs:** [Workflow opnsense](https://github.com/zwiebelchen/bergfried/actions/workflows/opnsense.yml), einen Lauf öffnen,
*Summary*. Er entsteht aus den Ergebnissen selbst und nennt den Commit, aus dem die geprüften Pakete gebaut sind, den Commit des Testskripts und die
installierten Versionen. Wurde während der Installation eine neue Fassung veröffentlicht, steht dort *unknown* statt einer Vermutung. Die Tabelle hier ist ein Auszug von Hand, Stand 23.12.2026.

`tools/test-opnsense.py` startet nach jedem Bau das offizielle Image von OPNsense 26.7 in einer virtuellen Maschine, richtet die
Paketquelle ein wie ein Administrator und installiert alles. Dahinter steht ein Client, davor ein Webserver. Die Einstellungen kommen über
dieselben Schnittstellen wie von der Oberfläche; danach probiert der Client, ob der Schutz greift.

| Prüfung | Ergebnis |
|---|---|
| Installation aller Pakete auf 26.7.11 | gelungen |
| 16 Seiten, 18 Abfragen der Schnittstellen | alle beantwortet, keine PHP-Fehler |
| Anwendung gesperrt (TikTok) | Name aufgelöst als `0.0.0.0`, auch über einen fremden DNS-Server (8.8.8.8 wird umgeleitet) |
| TLS/QUIC-Schicht | dieselbe Seite über ihre echte Adresse, am DNS vorbei: Verbindung kommt nicht zustande |
| SafeSearch, DoH in Firefox | `forcesafesearch.google.com`; `use-application-dns.net` gibt es nicht |
| IPS mit Emerging Threats | bekannter User-Agent eines Trojaners (*BlackSun*) aufgehalten, unverschlüsselt und im entschlüsselten HTTPS |
| URL-Regel | `/secret` gesperrt, der Rest der Seite geht |
| Ereignisse | Einträge aus IPS, URL-Regeln, Servernamen, DLP und WAF |
| Entschlüsselung | fremde Seite entschlüsselt, Bank mit Original-Zertifikat |
| Data Loss Prevention | Datei mit drei IBAN kommt nicht an, andere Datei schon |
| Web Application Firewall | interne Seite von außen erreichbar, `<script>` in der Adresse abgewiesen |
| IPv4: HTTP, TLS 1.2, TLS 1.3 und QUIC | Erlaubtes geht, gesperrte Namen und der Trojaner nicht; mit Entschlüsselung ist QUIC gesperrt |
| IPv6: dasselbe | **0.48:** HTTP, TLS 1.2, TLS 1.3, QUIC, DNS-Umleitung und entschlüsselte Seiten bestanden, gesperrte Namen gesperrt. Trojaner-Regeln griffen nur im entschlüsselten Verkehr, **0.49: alles bestanden**, auch die Trojaner-Regeln und die Web Application Firewall über IPv6. |
| nDPI im Datenpfad | BitTorrent erkannt und getrennt, eine andere Verbindung auf demselben Port geht |
| Datenvolumen | mit eingeschalteter Entschlüsselung: 40 MB geladen, 42 MB gezählt; über der Grenze gehen HTTP und HTTPS nicht mehr, HTTP zeigt die Seite mit dem Grund, DNS und eigenes Netz gehen weiter; nach dem Anheben der Grenze ist das Internet wieder da |
| Zentrale Verwaltung, zwei Firewalls | nur prüfen, verteilen, bestätigen, wieder entfernen: alles richtig; die zweite Firewall sperrt nach dem Verteilen und lässt nach dem Entfernen durch |
| Hochverfügbarkeit, zwei Firewalls mit CARP | alle elf Bereiche werden abgeglichen; nach dem Ausfall des Hauptknotens ist das Internet nach 6 Sekunden wieder da; nicht angewendete Einstellungen meldet der zweite Knoten; der erste übernimmt nach der Rückkehr wieder |
| Lastverteilung nach Netzen, zwei virtuelle Adressen | **0.54:** Jede Hälfte der Geräte geht über ihre eigene Firewall ins Internet, beide sperren; fällt eine aus, übernimmt die andere nach 6 Sekunden, danach teilen sie sich die Arbeit wieder; Quarantäne und Freigabe gleichen sich in beide Richtungen ab |
| Verschlüsseltes DNS, Unbound auf allen Schnittstellen | **0.54:** DoT und DoH antworten und sperren; **0.62:** auch DoQ und DoH3 antworten, gesperrte Namen sind über alle vier Wege gesperrt |
| Chrome, Google-App und Play Store unterscheiden | Aufzeichnung auf einer eigenen Firewall mit einem Android-Handy, 24. Dezember 2026: 11 verschiedene Kennungen. Chrome bietet als einziges *trust anchors* an, die Google-App und der Play Store nicht |
| Nur Browser entschlüsseln | **0.60:** Eine Verbindung wie von Chrome wird entschlüsselt, eine wie von der Google-App und `curl` bekommen das echte Zertifikat; nach dem Abschalten wird wieder alles entschlüsselt. Der Zähler auf der Seite hinkte hinterher, behoben in `os-bergfried-tls` 0.23 |
| Schädliche Adressen unter großen Diensten | **0.59:** Die beiden echten Listen werden geladen (291.659 verschiedene Adressen). Eine Adresse aus der Liste wird mit eigener Seite gesperrt, eine andere beim selben Dienst geht weiter |
| Gefälschte Anmeldeseiten | **0.62:** gemeldet und im Ereignis-Log; mit *Warn* erscheint die Warnseite, das abgeschickte Formular kommt nicht beim Server an |
| Datenvolumen im Alltag | **0.58**, eigene Firewall mit Handy über OpenVPN, 24. Dezember 2026: Grenze 500 MB für einen Benutzer, ein großer Download bricht bei 511 MB ab, gesperrt bis zum nächsten Tag |
| YARA und eigene Prüfsummen | **0.55:** beide halten die Datei auf, auch wenn sie vorher schon einmal geladen wurde |
| Dienste fallen aus | **0.54:** Squid, ClamAV, c-icap, HTML-Filter, Suricata, Web Application Firewall und Unbound laufen nach 0 bis 58 Sekunden von selbst wieder; in dieser Zeit kam keine Schadsoftware durch. Nach Speichermangel laufen Suricata und ClamAV nach 2 Minuten wieder |
| Listen von der Zentrale | **0.56:** kommen bei der zweiten Firewall an, ohne dass sie selbst lädt |
| Anmeldung vor einer internen Webseite | **0.55:** mit einem nachgebauten Anbieter (OpenID Connect): ohne Anmeldung kein Zugang, danach die Seite, ein anderer angemeldeter Benutzer wird abgewiesen |
| Dreimal hin und her in einer Minute, danach beide Knoten ohne Verbindung zueinander (Split Brain) | **0.53:** keine messbare Unterbrechung, Sperren gelten durchgehend, danach ist wieder genau ein Knoten aktiv; Quarantäne und Freigabe gelten auf beiden Knoten |

Durchsatz durch diese virtuelle Maschine (4 Kerne, 6 bis 8 GB, Client, Firewall und Server auf **demselben** Rechner). Die Zahlen taugen nur zum
Vergleich untereinander:

| Eingeschaltet | HTTP | HTTPS | neue HTTPS-Verbindung (Hälfte schneller als) |
|---|---:|---:|---:|
| nichts | 1.479 Mbit/s | 1.517 Mbit/s | 5,1 ms |
| Suricata im IPS-Modus, ohne Regelsatz | 1.219 Mbit/s | 1.264 Mbit/s | 6,4 ms |
| Suricata mit einem Regelsatz und Servernamen | 332 Mbit/s | 1.148 Mbit/s | 7,2 ms |
| dazu Entschlüsselung, HTML-Filter, IPS im entschlüsselten Verkehr, DLP | 271 Mbit/s | 682 Mbit/s | 14,7 ms |

Eine einzelne unverschlüsselte Übertragung bremst Suricata am stärksten, weil sie deren Inhalt mit allen Regeln vergleicht. Bei HTTPS sieht sie nur
den Aufbau der Verbindung.

### Wie viel wissen die freien Quellen?

`tools/detection-rate.py`, 23. Dezember 2026, 17:46 Uhr. Geladen werden nur Listen, keine Schadsoftware. Verglichen wird, was andere Stellen als schädlich melden, mit der Liste,
die der Bedrohungsschutz sperrt, und zwar so alt, wie sie auf einer Firewall wäre. Die Quellen sind nicht unabhängig: Die Liste sammelt unter anderem bei ihnen.

| | Domains, die gerade Schadsoftware ausliefern (URLhaus) | neues Phishing (OpenPhish) |
|---|---:|---:|
| eigene Domains | 577 | 90 |
| gesperrt, Liste einen Tag alt | 84,6 % | 38,9 % |
| gesperrt, Liste 8 Stunden alt | 87,0 % | 44,4 % |
| gesperrt, Liste gerade geladen | 88,0 % | 77,8 % |
| mittlere Liste (weniger Speicher), einen Tag alt | 81,6 % | 25,6 % |
| dazu Seiten unter großen Diensten | 117, davon 6,0 % gesperrt | 186, davon 4,8 % gesperrt |

Folgen: Seit 0.53 sieht der Bedrohungsschutz alle 4 Stunden statt einmal am Tag nach neuen Listen, und 1.798 Adressen ohne Namen, die Schadsoftware ausliefern, sind eine eigene Liste.
Seiten unter großen Diensten (Website-Baukästen, Dateiablagen) lassen sich nur im entschlüsselten Verkehr nach der ganzen Adresse sperren. Seit 0.59 gibt es dafür zwei Listen: am
24. Dezember 2026 nannten sie 278.986 Adressen mit Schadsoftware unter 53 Namen (vor allem GitHub) und 24.041 gefälschte Seiten unter 409 Namen (Google Docs, Kurzlinks, Dropbox).
Dieselbe Quelle nennt 17.304 ganze Namen, von denen 12.770 der normalen Liste fehlen, vor allem Seiten bei Website-Baukästen; sie sind seit 0.60 eine eigene Liste, die auch ohne Entschlüsselung wirkt.

Gemessen am 24. Dezember 2026, 11:06 Uhr, mit den 300 neuesten Meldungen von OpenPhish und einer zehn Stunden alten Liste von malware-filter:

| Neues Phishing | bisherige Liste | mit den Namen von malware-filter |
|---|---:|---:|
| unter großen Diensten (215) | 2,8 % | 16,3 % |
| eigene Domains (85) | 74,1 % | 76,5 % |

Die einzelnen Adressen trafen davon keine: Fast alle neuen Phishing-Seiten dieses Tages hatten einen eigenen Namen bei `pages.dev`, `vercel.app` und ähnlichen. Ihr Nutzen liegt bei Schadsoftware auf
GitHub; dafür gibt es keine unabhängige freie Quelle zum Vergleichen. Neues Phishing unter großen Diensten bleibt zu mehr als vier Fünfteln unerkannt.

Eine weitere freie Quelle ist geprüft und **nicht** übernommen: Die Sammelliste von *PhishDestroy* (MIT, 1,24 Mio. Domains) trifft 89,5 % derselben Meldungen unter Website-Baukästen. Das
beweist aber nichts, denn sie enthält OpenPhish selbst, also die Vergleichsliste. Außerdem sperrt sie echte Seiten wie `paypal.ca`, `airbnb.hu` und `fromsmash.com`: 42 von 5.265 Namen aus unseren
Katalogen. Ihre handgeprüfte Liste trifft nur 7,9 %. Neu registrierte Domains der letzten sieben Tage (HaGeZi, 3,7 Mio.) treffen keine einzige Baukasten-Seite und 8,6 % der eigenen Domains.
Mehr Listen schließen die Lücke also kaum; nötig ist eine eigene Erkennung gefälschter Seiten.
Von den 10.000 meistbesuchten Domains sperrt die Liste 20, darunter `mybluehost.me` und `hikvision-cctv.su`.

### Gefälschte Anmeldeseiten ohne Liste

`tools/fake-pages.py`, 24. Dezember 2026, 12:34 Uhr, erster Lauf, danach erst wurden weitere Marken ergänzt. Die Seiten werden nur als Text gelesen, nichts davon ausgeführt oder ausgefüllt.

| | Seiten | Ergebnis |
|---|---:|---|
| von OpenPhish gemeldet, noch erreichbar | 78 von 300 | 8 sofort erkannt, 33 sobald ein Kennwortfeld erscheint, 37 nicht |
| echte Anmelde- und Startseiten | 100 | kein Fehlalarm |

Die 33 sind eine Obergrenze: Ob das Feld im Browser wirklich erscheint, ist nicht geprüft, denn fremde Skripte führt der Test nicht aus. Nicht erkannt werden vor allem Marken, die nicht im Verzeichnis
stehen, und Seiten ohne sprechenden Titel. 222 Adressen waren schon wieder fort.

Zweite Messung, 26. Dezember 2026, diesmal auch mit den 4.000 meistbesuchten Websites (Tranco) und 1.000 weiteren unter .de, .at und .ch: ihre Startseite und die Anmeldeseite, auf die sie verweist.

| | Seiten | mit 0.24 | mit 0.26 |
|---|---:|---|---|
| echte Seiten, für gefälscht gehalten | rund 4.550 | 12 | 3 |
| echte Seiten, denen dafür nur ein Kennwortfeld fehlt | rund 4.550 | 105 | 4 |
| gemeldete Fälschungen, erkannt | 163 und 154 | 84 | 75 |

Fast alle Fehlalarme hatten eine Ursache: Die Beschriftung kleiner Zeichnungen (*Facebook*, *Google*) am Seitenende zählte als Titel der Seite. Dazu fehlten echte Adressen von Google, Microsoft, Amazon und TikTok.
Die 3 übrigen gehören zu `din.de` (2, danach behoben, aber nicht neu gemessen) und einer Erotikseite. Die beiden Läufe sahen nicht ganz dieselben Fälschungen, weil sie laufend verschwinden: Die 84 und 75 taugen nicht als genauer Vergleich.

Nicht gemessen ist die Erkennung von Dateien: Die bekannten Listen neuer Schadprogramme verlangen ein Konto, und das Projekt benutzt nur, was ohne Konto frei ist.

### Agent für Domänencontroller unter Windows

`tools/test-agent-windows.py`, Ablauf `agent`: echter Windows Server 2022 und 2025 mit Windows PowerShell 5.1, 23. Dezember 2026, alles bestanden. Installation als geplante Aufgabe,
Zertifikat geprüft, Schlüssel verschlüsselt abgelegt und nur für SYSTEM und Administratoren lesbar, echte Anmeldungen über das Netz aus dem Sicherheitsprotokoll, Umlaute, keine Wiederholungen,
Lebenszeichen, Nachliefern nach Ausfall der Firewall und Neustart des Agenten, Entfernen. Nachgebaut sind nur die Kerberos-Ereignisse 4768 und 4769, denn dort gibt es keine Domäne.

### Ausfälle auf der echten OPNsense

Stand: 0.54 bis 0.59, nach jedem Bau neu (`tools/test-opnsense.py`, Teil *failures*), zuletzt 24. Dezember 2026 mit 0.59, alles bestanden. Jeder Dienst wird einmal hart beendet
(`kill -9`), dabei lädt ein Gerät laufend eine Seite und die harmlose EICAR-Testdatei.

| Beendet | läuft von selbst wieder nach | in der Zwischenzeit |
|---|---:|---|
| Squid, ClamAV, c-icap, HTML-Filter, Suricata, Web Application Firewall, Unbound | 0 bis 58 s | die Testdatei kam nie durch; Seiten je nach Wahl gesperrt oder durchgelassen |
| Suricata und ClamAV, weil der Speicher voll war | 2 Minuten | wie oben |

Bis 0.53 starteten Squid und ClamAV nicht von selbst neu, siehe Abschnitt 4. Seit 0.63 gehört auch nDPI dazu: einmal beendet, einmal angehalten (`kill -STOP`), Ergebnis folgt mit dem nächsten Lauf.

### Stromausfall, beschädigte Dateien, volle Platte

Stand: 0.71, 26. Dezember 2026. Automatisch geprüft (`security/bergfried/tests/test_damage.py`): Neun Dateien und zwei Tabellen werden nacheinander geleert, mit Nullen gefüllt, abgeschnitten oder durch Datenmüll ersetzt. Nach einer Minute
ist jede ersetzt und gemeldet, isolierte Geräte bleiben isoliert. Auf einer vollen kleinen Platte laufen Sammeln und Übersetzen weiter, die Regeln bleiben gleich.

Vor 0.71 fand derselbe Test drei schwere Fehler: Ein beschädigtes Ereignis-Log legte jede Minute auch Überwachung, Quarantäne und Datenvolumen lahm, dauerhaft. Beschädigte Vorfälle fielen still aus. Nach Datenmüll in vier erzeugten
Dateien ließen sich Policies nicht mehr anwenden.

Auf der echten OPNsense, 26. Dezember 2026, 0.71 (`tools/test-opnsense.py`, Teil *failures*):

| Fall | Ergebnis |
|---|---|
| Fünf Dateien im Betrieb beschädigt | nach 67 Sekunden ersetzt und gemeldet, danach dieselben 24 Regeln |
| Dieselben Dateien beschädigt, dann Strom weg | Regeln beim Start geladen, Schutz arbeitet, Meldung im Ereignis-Log |
| Platte ganz voll, 5 Minuten | Regeln und Namenssperren wirken, keine Malware kommt durch, wird gemeldet. **Entschlüsselte Webseiten laden nicht** |
| Wieder Platz | alles arbeitet ohne Eingriff |

Dass bei voller Platte keine Seiten laden, war nicht erwartet. Der zweite Lauf (0.72, am selben Abend) bestätigte die Ursache: c-icap legt jede Datei vor dem Virenscan auf der Platte ab, und Squid zeigt *ICAP protocol error*. *Apply* nennt jetzt den
Grund. Zwei Prüfungen bestanden nicht:

* **Mit der Wahl *durchlassen* luden trotzdem keine Seiten.** Mit Squid und c-icap nachgestellt: Dasselbe geschah auch, wenn nur ClamAV fehlte. Die Wahl half also nur, wenn der ICAP-Dienst selbst fort war. Behoben in `os-bergfried-htmlfilter` 0.27
  und mit echtem Squid und c-icap geprüft: Platte voll, ClamAV fort, c-icap fort, danach wieder in Ordnung; leere, kleine, 300 KB und 30 MB große Dateien, mit und ohne Vorschau. Alles kommt an; arbeitet der Scan, bleibt Malware gesperrt.
* **Die Verhaltensanalyse brach ohne Platz ab** und hinterließ eine Fehlermeldung im Log. Behoben in 0.73.

Außerdem reparierte sich das beschädigte Ereignis-Log, ohne dass die Meldung es nannte; auch das ist in 0.73 behoben.

Der Lauf mit 0.73 und `os-bergfried-htmlfilter` 0.27 in der Nacht zum 27. Dezember bestätigte alles auf der echten OPNsense: Mit der Wahl *durchlassen* laden Seiten bei ganz voller Platte, mit *sperren* nicht, die Meldung nennt auch das
Ereignis-Log, kein Programm brach ab, und danach arbeitet alles wieder. Zwei Beobachtungen aus diesem Lauf:

* Zwei Namensprüfungen im Hauptteil scheiterten, direkt nach dem ersten *Apply*. Wahrscheinliche Ursache: Unbound startete für SafeSearch neu, bevor die Liste der gesperrten Namen fertig war, und liest sie danach nur einmal pro Minute. Eine
  bestehende Sperre war nicht betroffen, eine neue wirkte bis zu einer Minute später. Ab 0.74 kommt erst die Liste, dann der Neustart.
* *Apply* hatte trotz voller Platte noch genug Platz und meldete Erfolg. Die Prüfung erwartete einen Fehler; sie lässt jetzt beides zu.

Der Lauf mit 0.74 am selben Morgen: Hauptteil, Zusatzfunktionen und Verbund vollständig bestanden, neue Namenssperren wirkten nach 61 Sekunden (gemessen bis zur ersten gesperrten Antwort, *Apply* selbst nicht mitgezählt). Bei den Ausfällen zwei Fehler, nur bei voller Platte:

* **Unbound lief nicht mehr, im Netz gab es keine Namensauflösung**, bis wieder Platz war. Wahrscheinliche Ursache ist Bergfried selbst: Die Überwachung startet Unbound neu, wenn dessen Statistik ausfällt, und ohne Platz für seine Einstellungen
  kommt Unbound nicht wieder. In den drei Läufen davor geschah das nicht. Ab 0.75 startet Bergfried Unbound bei knappem Platz nicht mehr neu, weder dafür noch für SafeSearch.
* Die Verhaltensanalyse brach noch einmal ab.

Der Lauf mit 0.75 am Vormittag des 27. Dezember zeigte beides wieder, diesmal mit Log. Unbound: Nach dem Stromausfall im Test fehlte dessen Statistik, die Überwachung startete Unbound deshalb neu, und genau in diesen 20 Sekunden lief die
Platte voll. Der Test füllt sie in 80 Sekunden, direkt nach dem Start; er wartet jetzt, bis die Statistik läuft. Läuft die Platte ausgerechnet während eines Neustarts voll, bleibt Unbound aus, bis wieder Platz ist; das kann Bergfried nicht verhindern.
Die Verhaltensanalyse liest die Datenbank von Unbound, die sich dann nicht öffnen lässt. Ab 0.76 schreibt sie das ins Log und versucht es beim nächsten Mal wieder.

Der Lauf mit 0.76 am Mittag des 27. Dezember: Alle Prüfungen zur vollen Platte bestanden, auch Unbound läuft durchgehend. Neu gescheitert ist nur die eben ergänzte Prüfung: Nach dem Stromausfall kam die Statistik von Unbound gar nicht wieder, auch nicht nach
einem Neustart von Unbound. Mit DuckDB nachgestellt: Wird der Schreiber mitten in der Arbeit beendet und seine Zwischendatei beschädigt, endet der Logger von OPNsense bei jedem Start mit einem Fehler; ist die Datenbank selbst leer oder abgeschnitten, wartet
er endlos, und bis 0.76 mit ihm auch das Ereignis-Log von Bergfried samt Überwachung. Ab 0.77 legt Bergfried die beschädigte Statistik zur Seite und wartet beim Lesen höchstens 30 Sekunden.

Der Lauf mit 0.77 am Nachmittag: Alles andere bestanden, die Statistik kam trotzdem nicht wieder, Bergfried hielt die Datenbank für in Ordnung. Ein zweiter Lauf mit der Fehlermeldung des Loggers zeigte die Ursache: Der Datei fehlte nach dem Stromausfall das Ende. Sie lässt
sich öffnen, erst der erste Zugriff auf eine Tabelle scheitert (*Could not read enough bytes from file*). Ab 0.78 liest Bergfried vor der Reparatur alle Tabellen und macht dann dasselbe wie der Logger beim Start. Der Lauf damit (0.78, Commit `7000580`) bestand auf der echten OPNsense **alle vier Teile ohne einen Fehler**, 692 Prüfungen: Die Datenbank war nach dem Stromausfall wieder beschädigt, Bergfried legte sie zur Seite, und die
Statistik lief weiter.

Dauertest in der Nacht zum 27. Dezember, 0.74, 5 Stunden: 621.687 Anfragen, 275 GB, 2 fehlgeschlagen (nach 1,6 und 2,5 Minuten, je eine Minute ohne Antwort; Ursache offen, danach keine mehr). Freier Speicher am Anfang 2.936 MB, am Ende 4.185 MB,
kein Schutz fiel aus.

Dauertest in der Nacht zum 28. Dezember, 0.82 (Commit `a10fb9f`), 5 Stunden: 575.177 Anfragen, 255 GB, 9 fehlgeschlagen, alle in der ersten Viertelstunde. Freier Speicher am Anfang 2.691 MB, am Ende 4.210 MB, kein Schutz fiel aus.
* **Ursache der 9 Fehler:** Kurz vorher hatte der Test absichtlich viele Verbindungen sperren lassen. Suricata sperrt Adresse und Port einer solchen Verbindung noch eine Weile, und der Client nahm vier dieser Ports erneut
  (bei allen vier ist die Sperre von *TikTok* im Protokoll). Sehr wahrscheinlich war das auch die offene Ursache in der Nacht davor. Im Alltag trifft es nur, wer kurz nach einer Sperre mit demselben Port dasselbe Ziel anspricht.
  Der Dauertest nutzt ab jetzt andere Ports.
* **`www.amazon.de`** antwortete über die Firewall fünfmal mit 202, direkt mit 200. Vermutlich eine Prüfung auf Bots, die `curl` nicht beantwortet; belegt ist das nicht. Der Test hält ab jetzt den Grund fest.
* **Fehler im Test selbst:** Der Speicher pro Dienst wurde in keinem Dauertest gemessen, die Liste blieb leer (falscher Aufruf von `ps`). Belegt ist bisher nur, dass der freie Speicher der ganzen Firewall nicht abnahm. Behoben, der Test scheitert jetzt, wenn die Liste leer ist.
* **Kontrolle am selben Tag**, 60 Minuten, 0.82, andere Ports: 125.402 Anfragen, 56 GB, keine fehlgeschlagen, alle Seiten erreichbar. Speicher pro Dienst zum ersten Mal gemessen, Anfang und Ende: Suricata 2.176 und 1.942 MB
  (beide zusammen), Unbound 329 und 331, Squid 77 und 87, Web Application Firewall 55 und 56, HTML-Filter 30 und 97 MB. **Offen:** Der HTML-Filter wuchs nach 20 Minuten noch langsam weiter (86 auf 97 MB). Ob er sich fängt, zeigt erst
  der Lauf über 5 Stunden. ClamAV läuft im Dauertest nicht mit.

Dauertest in der Nacht zum 30. Dezember, 0.82 (Commit `a10fb9f`), 5 Stunden: 579.841 Anfragen, 257 GB, **keine fehlgeschlagen**. 386 von 387 Prüfungen bestanden, kein Schutz fiel aus. Freier Speicher am Anfang 2.659 MB, am Ende 4.406 MB.
* **Der HTML-Filter fängt sich:** Er wuchs von 31 MB auf 110 MB nach gut zwei Stunden und blieb dann bis zum Ende zwischen 108 und 112 MB. Damit ist der offene Punkt vom 28. Dezember für fünf Stunden beantwortet; ein sehr
  langsames Wachstum zeigt erst ein Lauf über Tage. Die anderen Dienste, Anfang und Ende: Suricata 2.128 und 1.561 MB (beide zusammen), Unbound 330 und 211, Squid 77 und 89, Web Application Firewall 53 und 54 MB.
* **Nicht bestanden:** `www.bund.de` antwortete durch die Firewall ein einziges Mal mit 503, direkt danach an ihr vorbei mit 200. Ob das 503 vom Server oder von Squid kam, ist nicht mehr festzustellen, der Test hielt nur die Zahl fest.
  Ab jetzt nennt er Uhrzeit und Absender. Hat die Seite selbst mit einem Fehler geantwortet und kommt wenige Sekunden später durch die Firewall, ist das ein Hinweis; beim dritten Mal in einem Lauf scheitert der Test. Fehler von Squid,
  Sperrseiten von Bergfried und ausbleibende Antworten zählen weiter sofort als Fehler, wenn die Seite an der Firewall vorbei geht.

### Latenz der Prüfkette

`BERGFRIED_LATENCY=1 pytest security/bergfried-htmlfilter/tests/test_latency.py`: echter Squid, Filter und Suricata auf einem Rechner mit zwei Kernen, Median einer kleinen Anfrage
nach dem Aufbau der Verbindung. Der Aufbau selbst dauert überall 3 bis 4 ms.

| Strecke | Seite |
|---|---:|
| direkt zum Webserver | 0,5 ms |
| Webproxy mit HTML-Filter | 1,4 ms |
| dazu eine zweite Prüfung wie der Virenscanner | 1,7 ms |
| dazu IPS, das mitliest | 2,0 ms |
| dazu IPS, das jede Antwort zurückhält | 2,5 ms |

Unsere Teile kosten also zusammen rund 1 ms, unnötiges Warten steckt nicht darin. Der größere Teil des Unterschieds auf der OPNsense (14,7 statt 7,2 ms) kommt vermutlich vom zweiten
TLS-Aufbau zwischen Webproxy und Server und von der Rechenzeit der verschachtelten Test-VM.

## 3. Automatisch geprüft

### Gesamtlauf unter Linux

Bau von 0.62, 24. Dezember 2026: 630 bestanden, 0 fehlgeschlagen, 34 übersprungen, dazu 54 in Rust. Suricata 7.0.3, Squid, Coraza, FreeRADIUS und nDPI sind dabei echte Programme; die Modelle
werden mit den Original-Klassen von OPNsense (Zweig 26.7) geprüft. Übersprungene Tests brauchen Netzwerkrechte oder Programme, die nur in eigenen Schritten des
Baus vorhanden sind.

| Paket | Tests | Was geprüft wird |
|---|---|---|
| bergfried | 313 | Compiler, DNS, Servernamen, IPS-Profile, Geräte, Datenvolumen, Schwachstellen, Übersicht, Überwachung, Mail, HA-Anmeldung, zentrale Verwaltung, Versionen |
| htmlfilter | 126 | Seiten durch echten Squid, IPS über zweite Suricata, URL-Regeln, YouTube-Kanäle, DLP, Cloud-Dienste, Sandbox, Last |
| identity | 58 | mehrere Domänen, Entra-Gruppen, lokale Benutzer, 802.1X, Microsoft 365, Google Workspace, Wazuh |
| waf | 48 | Prüfung von Anfragen und Antworten, Anmeldung mit OpenID Connect, Einstellungen, pf-Umleitung |
| tls | 18 | Einrichtung, Ausnahmen, Ausfallverhalten |
| dpi | 16 | Erkennung mit Mitschnitten von nDPI, Datenpfad, DHCP-Merkmale |
| yara, webfilter, misp, geoblock | 11, 7, 6, 6 | Regeln, Listen, Indikatoren, Länder |
| appcontrol, dnsdist, encdns | 6, 6, 3 | Katalog und Erkennungsrate, Weiterleitung, Optionen |

### Auf FreeBSD 15.1, bei jedem Bau

In einer virtuellen Maschine mit den fertigen Paketen: IPS im entschlüsselten Verkehr mit echter Suricata, nDPI im Datenpfad (ipfw divert), Web
Application Firewall zwischen zwei Jails, DLP für PDF in Capsicum, Zurückgehen auf eine ältere Version. Letzter vollständiger Bau: 0.62, alles
bestanden.

* **Datenvolumen** (0.52): 17 Prüfungen mit dem echten pf, alle bestanden. IPv4, IPv6 und Verkehr über den Proxy der Firewall werden gezählt, der im eigenen Netz
  nicht; Regeln und Zähler überstehen ein Neuladen der Firewall; nach der Grenze ist das Internet gesperrt, auch für laufende Übertragungen.

### Besondere Prüfungen

| Frage | Prüfung | Ergebnis |
|---|---|---|
| Schaltet *Allow* das IPS aus? | echte Suricata, 11 Servernamen, dazu eine IPS-Regel für alle | Nein. Alle 11 sieht das IPS, gesperrt sind genau die 6 richtigen |
| Hält DLP die Last aus? | 300 Geräte laden gleichzeitig je 3 MB hoch | richtig entschieden, langsamster Upload 2,8 s, höchstens 523 MB |
| Kann ein Gerät die anderen verdrängen? | ein Gerät hält 40 Uploads offen, 20 andere laden hoch | Nein, alle 20 geprüft |
| Archive, die beim Entpacken explodieren | 24 gleichzeitig, je 800 MB entpackt | Dienst läuft weiter, langsamster 6,5 s, höchstens 838 MB |
| Upload größer als die Grenze | mit *Block traffic when these fail* | gesperrt, nichts geht hinaus |
| Gleicher Text, anderes Format | TXT, Word, PDF | derselbe Fingerabdruck |
| Gefälschte Anmeldung an Webseiten | falsche Unterschrift, `alg: none`, fremder Empfänger, abgelaufen, vertauschter `state` | alle abgewiesen |
| Zentrale Verwaltung | eine Firewall lehnt ab; Bestätigung bleibt aus; falsches Zertifikat | nirgends geändert; vorige Einstellungen zurück; Schlüssel nicht gesendet |
| IPS fällt aus | Suricata angehalten | je nach Einstellung gesperrt oder ohne Prüfung weiter |

### Wie gut werden Anwendungen erkannt?

`tools/app-quality.py` vergleicht den Katalog (Servernamen für DNS- und TLS/QUIC-Schicht) mit zwei Quellen, die nichts mit seiner Herkunft zu tun
haben. Verglichen wird nur, was beide kennen.

| Referenz | Anwendungen | Server | richtig | unbekannt | falsch |
|---|---:|---:|---:|---:|---:|
| aufgezeichneter Verkehr aus den Tests von nDPI | 64 | 194 | 93,3 % (vorher 90,7) | 6,7 % | 0 % (vorher 0,5) |
| Namensliste in nDPI | 73 | 368 | 91,6 % (vorher 76,5) | 8,4 % | 0 % |

Die fehlenden Server der zweiten Zeile wurden zum Teil aus dieser Liste ergänzt, sie ist seitdem kein unabhängiger Maßstab mehr. Mehr als die Hälfte
der unbekannten im aufgezeichneten Verkehr sind Zufallsnamen von Tor: Die erkennt nur nDPI im Datenpfad, kein Namenskatalog. Verwandte
Anwendungen eines Anbieters (etwa Facebook und Instagram) zählen als richtig. Nicht gemessen ist, wie oft ein echter Client an einem Tag
Server benutzt, die weder nDPI noch der Katalog kennt.

### Messwerte

Sie stammen aus Testmaschinen und sind **kein** Durchsatz einer Firewall.

| Messung | Wert |
|---|---|
| Zweite Suricata, zusätzliche Zeit pro Anfrage (FreeBSD-VM) | 0,05 ms, 0,5 ms für eine Seite mit 50 kB |
| Web Application Firewall mit echtem Coraza | 1,3 ms pro Anfrage |
| Speicher der Dienste auf der OPNsense-VM (6 GB, IPS mit 29.076 Regeln, entschlüsselter Verkehr mit 12.577 Regeln) | Suricata 1.063 MB, zweite Suricata 329 MB, Unbound 230 MB, HTML-Filter und DLP 108 MB, WAF 63 MB, Squid 54 MB |
| Speicher des HTML-Filters mit 193.058 Regeln | 76 MB |
| Unbound-Daten: Werbefilter *Normal* mit voller Malware-Liste (1.049.206 Domains) | 550 MB |
| dasselbe mit der mittleren Malware-Liste (455.074 Domains) | 317 MB |
| dasselbe mit Werbefilter *Light* und mittlerer Liste (383.083 Domains) | 275 MB |
| Suricata 7 mit 12.500 künstlichen HTTP-Regeln: Aho-Corasick (Vorgabe von OPNsense) / Hyperscan | 329 MB / 106 MB |
| Text von 20 MB lesen und Fingerabdruck bilden | 1,2 s |

### MISP mit einem echten Server

`tools/test-misp.py`, Workflow *misp*: MISP 3.0.1 in den Containern des MISP-Projekts. Bestanden: Adressen, Netze, Namen und Prüfsummen kommen an; Entwürfe und Einträge ohne *to_ids* nicht;
Auswahl nach Schlagwort; öffentliche DNS-Server von der Warnliste werden ausgelassen; ClamAV erkennt die Datei; Treffer werden an MISP zurückgemeldet.

## 4. Dabei gefundene und behobene Fehler (23.12.2026)

* Allow- und Pass-Regeln beendeten in Suricata auch die Angriffserkennung.
* URL-Regeln für Benutzer wirkten nicht, wenn die Policy zusätzlich ein Netz nannte.
* Policies nur mit URL-Regeln bekamen An- und Abmeldungen nicht mit.
* **TLS-Inspection, bis 0.52:** Die Umleitung zum Webproxy ging am Filter von pf vorbei. In entschlüsselten Netzen griffen Quarantäne, Freigabe neuer Geräte, Policies nach Adresse oder Land und das Datenvolumen bei Webverkehr nicht. Aufgefallen, weil das Datenvolumen auf der echten OPNsense nichts zählte. Seit 0.53 geändert. Mit 0.54 auf der echten OPNsense bestätigt: Policy nach Adresse, Quarantäne und Datenvolumen sperren HTTP und HTTPS auch bei eingeschalteter Entschlüsselung.
* Datenvolumen, bis 0.52: Grenzen für Benutzer und Geräte hingen an einem zweiten Eintrag mit der Adresse `10.0.0.5/32` statt an der Person und griffen nie. Der nachgebaute Test lieferte die Adressen in einer anderen Schreibweise als das echte Programm. Außerdem wurde nicht gezählt, was vor dem Einschalten schon lief.
* Zeitpläne, gemeinsames Ereignis-Log, Wazuh und Google Workspace, bis 0.53: Die regelmäßigen Aufgaben dafür begannen erst nach dem nächsten Neustart oder Update der Firewall, weil OPNsense seine Aufgabenliste nur dann neu schreibt. Behoben in 0.54.
* Ausfälle, bis 0.53: Beendet sich Squid, ClamAV oder c-icap, wurde das nach 40 bis 90 Sekunden gemeldet, aber niemand startete den Dienst neu. Und startete c-icap, bevor ClamAV seine Signaturen geladen hatte, ließ es Schadsoftware ohne Meldung durch. Seit 0.54 startet Bergfried diese Dienste selbst, in der richtigen Reihenfolge.
* Dienste starten von selbst neu, 0.54 bis 0.57: Speicherte jemand gerade Einstellungen, konnten Bergfried und OPNsense denselben Dienst gleichzeitig starten, und *Apply* meldete einen Fehler. Ab 0.58 wartet Bergfried nach einer Änderung zwei Minuten.
* Dauertest, 24.12.2026: Die Firewall startete zweimal nach etwa zehn Minuten Last neu (`panic: spin lock held too long`, der Kernel wartete auf die serielle Konsole). Ursache war sehr wahrscheinlich der Testaufbau: Niemand las die Konsole, QEMU hielt die Schnittstelle an. Seit der Test sie mitliest, liefen 60 und 15 Minuten ohne Absturz: 112.156 Anfragen und 50 GB in einer Stunde, 76 davon fehlgeschlagen, freier Speicher am Anfang 3007 MB, am Ende 3019 MB, kein Dienst fiel aus.
* Im selben Lauf lieferten echte Webseiten *503*, daran vorbei gingen sie. Über IPv4 gehen sie auch durch die Firewall. Das Testnetz verteilt IPv6-Adressen, hat aber kein IPv6 ins Internet. Das kann auch in echten Netzen passieren: Mit Entschlüsselung kann der Browser dann nicht von selbst auf IPv4 ausweichen, weil der Webproxy die Verbindung schon angenommen hat. Dann IPv6 im Netz abschalten oder den Anschluss in Ordnung bringen.
* **DoQ und DoH3 antworteten nicht, bis 0.61:** dnsdist nahm die Verbindung an, konnte aber nichts senden (`CryptoFail`). Ursache ist die QUIC-Bibliothek *quiche* 0.24.5 aus den Ports: Der Übersetzer strich den ersten Aufruf, der den AES-Schlüssel vorbereitet. Unter FreeBSD scheiterte sogar der eigene Server von quiche. Seine Entwickler haben das im März 2026 behoben (Commit 33cf86f2); wir bauen quiche mit dieser Korrektur (`tools/patches`), und der Bau bricht ab, wenn quiche nicht senden kann.
* **Virenprüfung, bis 0.54:** Eine Datei, die der Webproxy schon im Speicher hatte, kam auch dann noch von dort, wenn ClamAV sie inzwischen als Schadsoftware kannte. Selbst wenn Squid beim Server neu nachfragte, zog es die alte Kopie der Sperrseite vor. Ab 0.55 behält der Webproxy bei eingeschalteter Virenprüfung nichts mehr im Speicher.
* Eine Firewall lädt die Listen für alle, 0.53 bis 0.55: Die Zentrale gab sie nie weiter, weil ein Feldname doppelt belegt war; jede Firewall lud weiter selbst, ohne Meldung. In 0.56 behoben und auf der echten OPNsense bestätigt; ein Fehler dabei steht im Log.
* TLS-Ausnahme pro Gerät, 0.54 bis 0.56: Sie griff nicht bei Geräten ohne Namen, weil deren MAC-Adresse mit Doppelpunkten nicht erkannt wurde, und nicht für Namen, die auf der Firewall selbst eingetragen sind (*Host Overrides*). Das Zweite ist seit 0.55 behoben, das Erste seit 0.57, beides auf der echten OPNsense bestätigt.
* **Verschlüsseltes DNS (DoT, DoH, DoQ, DoH3) und der ECH-Filter, bis 0.53:** Stand Unbound auf *All interfaces*, der Vorgabe von OPNsense, öffnete es die zusätzlichen Ports nicht: Mit `interface-automatic` übergeht es jede weitere `interface`-Zeile, ohne Meldung. Mit ausgewählten Schnittstellen ging es. Seit 0.54 bekommt Unbound die Ports über `interface-automatic-ports`; den internen Port zwischen dnsdist und Unbound sperrt die Firewall für alle anderen.
* **Neue Signaturen für ClamAV (eigene YARA-Regeln, Prüfsummen, MISP, Sandbox), bis 0.53:** Kamen zwei Änderungen kurz nacheinander, konnte die zweite wirkungslos bleiben, bis ClamAV das nächste Mal alles neu las. Seit 0.54 prüft Bergfried mit einem Testtext, ob ClamAV die neuen Signaturen wirklich benutzt, und fordert es sonst jede Minute erneut auf.
* Listen mit Adressen: Ein Eintrag `0.0.0.0/0` wäre angenommen worden und hätte alles gesperrt. Zu große Netze werden jetzt übergangen.
* DLP: Die Speichergrenze galt nicht fürs Entpacken, und ein Gerät konnte sie allein ausschöpfen.
* Die Überwachung hielt die Suricata von OPNsense für lebendig, solange nur die zweite lief.
* Die Übersicht zeigte Schutzarten als aktiv, die nur einen Teil des Verkehrs sehen.
* URL-Regeln ließen sich nicht speichern: OPNsense verlangt, dass das Muster den ganzen Text trifft. Gefunden auf der echten OPNsense.
* HA: Nach einem Abgleich ohne *reconfigure all* arbeitete der zweite Knoten still mit alten Policies weiter. Jetzt steht es in der Übersicht.
* Die Anzeige *Who needs the memory?* war unter FreeBSD leer, `ps` liest seine Optionen dort anders. Gefunden im Praxistest.
* Das Formular der Web Application Firewall zeigte gespeicherte Einstellungen nicht an. Gefunden auf der echten OPNsense.
* IPS und IPv6: OPNsense führt in `HOME_NET` nur IPv4-Netze. Für Suricata trifft `$EXTERNAL_NET` dann nie auf IPv6 zu, fast alle Regeln griffen dort nicht. Gefunden auf der echten OPNsense, mit Suricata nachgestellt.
* Netze mit fester IPv4-Adresse und IPv6-Präfix vom Provider (*Track interface*): Policies für dieses Netz kannten das IPv6-Netz nicht.
* Ereignis-Log: Der Filter nach *Data in uploads*, *Cloud services* und *Sandbox* zeigte alle Ereignisse.
* 802.1X, vor der Veröffentlichung: Im Accounting steht bei PEAP und TTLS ein Name, den das Gerät frei wählt. Mit echtem FreeRADIUS nachgestellt, jetzt zählt nur der geprüfte Name.

* **Seltene Fehlerseite 503, bis 0.69:** Bei 5 von 125.917 Anfragen antwortete der Web Proxy sofort mit `ERR_CONNECT_FAIL`. Das Betriebssystem lehnte seine Verbindung zum Server ab (Fehler 13), vermutlich weil ihr Port in der Zustandstabelle von pf noch zu einer alten Verbindung gehörte. Ab 0.70 versucht der Web Proxy es bis zu zweimal neu. Nachweis: siehe nächster Punkt.
* **Dauertest vom 26.12. mit 0.70:** 5 Stunden mit 20 Clients, 614.947 Anfragen, 272 GB. Eine Anfrage schlug fehl: Der Client nutzte noch einmal den Port einer Verbindung, die Suricata 11 Minuten vorher beim Angriffstest gesperrt hatte. Keine Fehlerseite 503, keine Schutzfunktion fiel aus, freier Speicher 2.840 MB am Anfang und 4.345 MB am Ende.
* **Stillstand im Test am 25.12.:** Bei einer Geschwindigkeitsmessung war die Firewall nicht mehr erreichbar. Der Test hatte die serielle Konsole nicht gelesen, und an einer vollen Konsole bleibt der Kernel stehen. Seit sie immer gelesen wird, trat es nicht mehr auf.
* **`bergfried-rollback` mit pkg 2.10, bis 0.70:** Seit pkg 2.10.0 lässt `pkg install -f` die neuere Version stehen und meldet Erfolg. Das Werkzeug behauptete dann, die ältere sei installiert. Ab 0.71 holt es das Paket einzeln und prüft das Ergebnis. Der Bau fand das am 26. Dezember 2026.
* **Lücke bei *Block these networks when it fails*, `os-bergfried-dpi` 0.12 bis 0.14:** Startete der Prüfprozess neu, fehlten die Regeln für einen Moment. Eine Verbindung, die genau dann begann, kam ungeprüft durch und blieb es. Ein
  Test auf FreeBSD fand das am 26. Dezember 2026, zufällig: Davor lief er mehrmals durch. Ab 0.15 tauschen neue Regeln den Platz mit den alten. Geprüft mit einer neuen Verbindung alle 20 ms, während der Prozess viermal abgeschossen
  wird und siebenmal neue Einstellungen bekommt. Dieser Test zeigte noch etwas: Neue Einstellungen zählten als Absturz, nach mehreren in kurzer Zeit blieben die Netze bis zu einer Minute gesperrt; auch behoben.
* **Hängende Verbindungen, bis 0.68:** Im Dauertest vom 25.12. (5 Stunden, 550.019 Anfragen, 244 GB) blieb etwa jede 2.100. Verbindung zum Web Proxy 60 Sekunden ohne Antwort. In 12 von 12 untersuchten Fällen hatte die Firewall genau einmal geantwortet und dann nie wieder. Erklärung: Suricata im IPS-Modus nutzt netmap, und unter Volllast verwirft netmap einzelne Pakete. Trifft es die erste Antwort, vergisst der Kernel den Versuch und beantwortet den nächsten mit einer anderen Sequenznummer, die pf nicht mehr zuordnet und verwirft. Ab 0.69 ist die Regel für den Web Proxy an dieser Stelle weniger streng (`sloppy state`), die Nummern prüft der TCP-Stack der Firewall selbst. Nachweis: Eine Stunde mit 0.69 und 125.917 Anfragen (56 GB) brachte keinen solchen Fall mehr, zu erwarten waren etwa 60. Der freie Speicher nahm nicht ab, und kein Schutz fiel über die 5 Stunden aus. Dieselbe Ursache konnte bis `os-bergfried-waf` 0.8 und `os-bergfried-encdns` 0.13 auch Besucher der Web Application Firewall und DoT/DoH treffen, wenn Suricata dort im IPS-Modus läuft; beide haben ab 0.9 und 0.14 dieselbe Regel. Beobachtet wurde es dort nicht.
* **DNS-Statistik von OPNsense, bis 0.65:** Unbound schreibt zu jeder gesperrten Anfrage die Kennung der Policy in seine Statistik, und die Spalte nimmt nur UUIDs an. Unsere Kennungen waren keine: Beim ersten von Bergfried gesperrten Namen beendete sich der Protokolldienst von OPNsense. Danach fehlten alle DNS-Anfragen in *Reporting ▸ Unbound DNS*, im Dashboard und im Ereignis-Log, gesperrt wurde weiter richtig. Ab 0.66 behoben, und die Überwachung startet den Protokolldienst wieder. Gefunden, weil der Test eine Ausnahme aus einem DNS-Ereignis machen wollte.
* **Hängende Dienste, bis 0.64:** `daemon(8)` wartet auf sein Programm. Hing DPI-Dienst, HTML-Filter, Web Application Firewall oder zweite Suricata, kam der Neustart nie zu Ende, und die Überwachung wartete mit. Ab 0.65 wird ein Dienst, der sich nicht beenden lässt, nach 10 bis 45 Sekunden abgebrochen. Gefunden, weil der Test den DPI-Dienst anhält statt beendet.

### Eigene Sicherheitsprüfung (24.12.2026)

Vom selben Entwickler, kein Ersatz für eine unabhängige Prüfung. Behoben in 0.65:

| Fund | Folge | Schwere |
|---|---|---|
| Domain-, Geräte- und Servernamen standen in Attributen der Seiten, ohne dass Anführungszeichen ersetzt wurden | Ein Gerät im Netz hätte mit einer gebauten DNS-Anfrage Programmcode in die Oberfläche des Administrators bringen können (*Top blocked domains*) | hoch |
| Entpacken im HTML-Filter und in der DLP ohne Grenze pro Stück | 1.617 Byte Brotli werden zu 2 GB: Eine Webseite konnte den Speicher der Firewall füllen | hoch |
| URL-Regeln verglichen `/x/../spiele` wörtlich | Ein Programm (kein Browser) kam an einer Sperre für `/spiele` vorbei | mittel |
| Zeilenumbrüche in Namen im Syslog, Formeln im CSV-Export | Gefälschte Zeile im SIEM, Formel in der Tabellenkalkulation | niedrig |

Geprüft ohne Fund: Alle Aufrufe, die etwas ändern, verlangen POST; Archive werden nur gelesen, nie auf die Platte entpackt; keine Eingabe gelangt in eine Shell.

Zufällig beschädigte Eingaben: ICAP-Nachrichten, Kodierungen, Webseiten, Uploads (ZIP, Office, Formulare) und Adressen, kurz bei jedem Bau (`fuzz.rs`) und einmal 20 Minuten je Teil. Fertig: 2,7 Millionen Adressen und 18.873 kodierte Datenströme ohne Absturz.
DPI-Dienst mit AddressSanitizer (`tools/fuzz-dpi.py`): 270.712 beschädigte Pakete aus 352 Mitschnitten, kein Absturz. nDPI selbst war dabei nicht instrumentiert.

Der DPI-Dienst liest fremde Pakete in C. Ab 0.68 hat der auswertende Prozess keine Rechte mehr: Ein Fehler in nDPI gibt einem Angreifer nicht mehr die ganze Firewall. Er sieht aber weiter den Verkehr der Policy-Schnittstellen.

**Umgehungen einer Sperre (ab 0.79):** `tools/evade.py` versucht im Test auf der echten OPNsense auf 23 Arten, eine gesperrte Anwendung doch zu
erreichen, über IPv4 und IPv6: zerteilte Namen, viele TLS-Records, sehr große Handshakes, andere Ports, QUIC, ECH, HTTP, falscher oder fehlender Servername.
Dazu sieben Wege an fremdes DNS. Was schon ohne Schutz nicht geht, zählt nicht. Ergebnis auf der echten OPNsense mit 0.79 und HTML-Filter 0.28, 27. Dezember 2026:

| | gesperrt | offen |
|---|---|---|
| IPS, ohne Entschlüsselung | 43 von 52 | falscher Servername, keiner, ECH mit harmlosem Namen (je IPv4 und IPv6, bekannte Grenzen); QUIC auf Port 8443 (IPv4 und IPv6), DNS auf Port 5353 |
| mit Entschlüsselung | 47 von 52 | ECH mit harmlosem Namen (IPv4 und IPv6, bekannte Grenze); QUIC auf Port 8443 (IPv4 und IPv6), DNS auf Port 5353 |

**Mit 0.82** (28. Dezember 2026, Commit `a10fb9f`), in zwei Teilen des Tests gleich: IPS 46 von 52, mit Entschlüsselung 50 von 52. Offen sind nur noch die bekannten Grenzen.

**Update im laufenden Betrieb** (28. Dezember 2026, Testskript `f7dc92e`, ab jetzt nach jedem Bau): mit `bergfried-rollback` zurück auf 0.79, dann mit `pkg upgrade` auf 0.82.
Alle Prüfungen bestanden: Policies unverändert, Sperren halten nach dem Update, Suricata startet nach dem ersten *Apply* einmal neu und beim nächsten nicht mehr, danach ist
auch QUIC auf anderen Ports gesperrt. **Während des Neustarts prüft Suricata nichts:** Am DNS vorbei kam eine gesperrte Seite von Sekunde 4 bis 44 nach *Apply* durch
(virtuelle Maschine, rund 29.000 Regeln). Sperren über DNS und Adressen (pf) hängen nicht an Suricata.

Dieselben Wege zu einem erlaubten Namen: mit IPS kommen alle 46 durch, mit Entschlüsselung lehnt Squid den Namen mit Punkt am Ende ab.

Gefundene Lücken:

* **Punkt am Ende des Servernamens** (`www.tiktok.com.`): Die Regel griff nicht, der Server antwortete trotzdem.
* **HTTP ohne Verschlüsselung** bei bekannter Adresse: Nur das DNS sperrte, der Aufruf selbst wurde nicht geprüft.
* **Falscher oder fehlender Servername** in entschlüsseltem Verkehr: Der Handshake nannte eine erlaubte Seite, die Anfrage darin eine gesperrte. Ab
  `os-bergfried-htmlfilter` 0.28 prüft Bergfried auch den Namen in der Anfrage (bis 5.000 Namen pro Policy).
* **QUIC auf anderen Ports:** Suricata sucht QUIC von sich aus nur auf 443 und 80. Ab 0.82 legt Bergfried `conf.d/bergfried-quic.yaml` an, dann auch auf 1024 bis 65535.
* **DNS auf Port 5353 und 9953:** Dort antworten OpenDNS und Quad9 auch. Ab 0.80 sperrt die DNS-Erzwingung beide Ports ins Internet; im eigenen Netz bleibt 5353 frei (Drucker, Lautsprecher).
* **Fehler in 0.80 und 0.81, behoben in 0.82:** „Apply“ in der Oberfläche setzte die neue QUIC-Einstellung nicht, das tat nur der stündliche Lauf. Bis dahin blieb QUIC auf anderen
  Ports offen, und der stündliche Lauf startete Suricata mitten im Test neu; währenddessen prüfte sie nichts (0.80: 10 offene Prüfungen, 0.81: 18 und 4). Außerhalb dieser Zeit
  waren nur die bekannten Grenzen offen (IPS 46 von 52, mit Entschlüsselung 50 von 52). In 0.80 lag die Einstellung zudem in derselben Datei wie der Socket für das IPS nach
  Benutzern, beide hätten sich abwechselnd überschrieben (behoben in 0.81).

## 5. Offen

* Echte OPNsense: Anmeldung vor Webseiten mit einem echten Anbieter, Freigabe neuer Geräte, Trennung privater Konten bei Microsoft und Google,
  Mailberichte, IPS mit vielen echten Clients.
* Schwachstellen: Bericht einer echten Greenbone-Installation (getestet: nachgebauter Bericht im selben Format, echtes Verzeichnis der CISA).
* 802.1X mit einem echten Switch oder Access Point (getestet: echter FreeRADIUS mit der Konfiguration von os-freeradius, PEAP, TTLS, EAP-TLS mit `eapol_test`).
* Sandbox mit einem echten CAPEv2-Server.
* Microsoft 365 und Google Workspace mit einem echten Mandanten, Wazuh mit einem echten Server (getestet: nachgebaute Antworten).
* Bricht das IPS eine schon laufende Übertragung ohne Längenangabe ab, meldet Squid dem Programm keinen Fehler: Die Datei ist unvollständig, der Schadcode fehlt.
* Zwei Knoten mit Hochverfügbarkeit auf echter Hardware.
* Agent in einer echten Domäne (Kerberos), Gruppen aus einem echten Active Directory, mehrere Domänen, echtes Entra ID.
* Durchsatz, neue Verbindungen pro Sekunde und Latenz auf echter Hardware, mit 1 GBit/s und mehr.
* Dauerbetrieb über Wochen.
* Sicherheitsprüfung durch jemand anderen.

## Selbst ausführen

```sh
export OPNSENSE_CORE=… OPNSENSE_PLUGINS=…        # Quellen von OPNsense, Zweig stable/26.7
export BERGFRIED_ICAPD=security/bergfried-htmlfilter/contrib/target/release/bergfried-icapd
python3 -m pytest -q -rs security/*/tests
python3 -m pytest -q -rP security/bergfried-htmlfilter/tests/test_dlp_load.py    # Last, mit Messwerten
```

Durchsatz und Latenz durch eine Firewall misst `tools/benchmark.py` mit zwei Rechnern, einem auf jeder Seite:

```sh
python3 benchmark.py serve                                      # Rechner hinter der Firewall
python3 benchmark.py run 192.0.2.10 --label "ohne Schutz"       # Rechner davor, Schutzarten aus
python3 benchmark.py run 192.0.2.10 --label "IPS"               # noch einmal mit eingeschalteter Schutzart
python3 benchmark.py compare                                    # Tabelle mit allen Messungen
```

Der vollständige Aufbau steht in `.github/workflows/packages.yml`.
