# Torwacht

[English](README.md) · **Deutsch**

Moderne Firewall-Steuerung für Windows – Rust + Tauri. Ersatz für Windows10FirewallControl, aufgebaut auf der
Windows-Firewall (keine eigenen Treiber). Die Oberfläche gibt es auf Deutsch und Englisch; ohne eigene Einstellung
folgt sie der Anzeigesprache von Windows.

| Nachfrage | Programm-Ansicht |
|---|---|
| <img src="docs/screenshots/nachfrage.png" width="300" alt="Nachfrage-Fenster bei einem verdächtigen Programm"> | <img src="docs/screenshots/programm.png" alt="Programm-Ansicht mit Status, Verbindungen, Regeln und Protokoll"> |

<img src="docs/screenshots/auswertung.png" alt="Auswertung mit Auffälligkeiten, Datenverkehr je Tag, Programmen und Ländern">

*Screenshots mit Testdaten aus der Browser-Vorschau.*

## Bauen und installieren

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
powershell -ExecutionPolicy Bypass -File dist\Torwacht\install.ps1
```

`install.ps1` kopiert nach `C:\Program Files\Torwacht`, richtet den Dienst und eine Anmelde-Aufgabe (höchste Rechte,
kein UAC-Dialog) ein. Entfernen: `C:\Program Files\Torwacht\deinstall.ps1`.

## Aufbau

| Teil | Aufgabe |
|---|---|
| `core/` | Datenmodell, Pipe-Protokoll, reine Logik (Nachfragen, Aufräumen, Hash-Schutz, Netzwerk-Profile, Wächter-Diff, Ereignis-XML) – `cargo test -p torwacht-core` |
| `dienst/` | Windows-Dienst (SYSTEM): Firewall über COM (`INetFwPolicy2`), Ereignisprotokoll (5157 + Firewall-Kanal), ETW-Datenraten, Verbindungen, Signaturprüfung, Schnappschüsse, Named Pipe |
| `app/` | Tauri-Oberfläche: Hauptfenster, Nachfrage-Fenster, Infobereich-Symbol, Programmsymbole |
| `ui/` | HTML/CSS/JS ohne Build-Schritt; `mock.js` simuliert den Dienst für die Browser-Vorschau; `i18n.js` und `en-*.js` enthalten die englischen Texte (Ausgangssprache ist Deutsch) |

**Sicherheit:** Die Pipe `\\.\pipe\Torwacht` lässt nur SYSTEM und *erhöhte* Administratoren zu. Ein Programm ohne
Adminrechte kann sich also nicht selbst freischalten. Deshalb startet die Oberfläche über eine Aufgabe mit höchsten Rechten.

**Wie Nachfragen funktionieren:** Im Modus „Nachfragen“ ist ausgehender Verkehr standardmäßig gesperrt. Windows
protokolliert jede blockierte Verbindung (Überwachung „Filterplattformverbindung“, Ereignis 5157). Der Dienst liest
das live mit und fragt bei Programmen ohne Regel nach.

## Funktionen

- **Modi:** Nachfragen · Vieles erlauben · Lernmodus (legt Freigaben automatisch an) · Alles blockieren (Not-Aus) · Aus
- **Nachfrage-Fenster:** Programm, Herausgeber laut Signatur, Ziel mit Hostname. Gilt für das ganze Programm, nur
  dieses Ziel, nur einen Port oder nur einen Dienst (svchost). Dauer: immer, 1 Stunde, bis zum Neustart oder 5 Minuten.
- **Verbindungen live** mit Datenrate je Programm (ETW) und Verlauf
- **Echte Hostnamen:** Torwacht liest die ETW-Ereignisse des DNS-Clients mit und zeigt den Namen, den ein Programm
  wirklich angefragt hat (z. B. `api.discord.com`), statt des Rückwärts-Namens des Servers (`server-…cloudfront.net`).
  Rein passiv; die Rückwärtsauflösung ist nur noch Ersatz.
- **Protokoll** blockierter Verbindungen; aus jedem Eintrag lässt sich eine Regel machen
- **Regeln:** alle Regeln der Windows-Firewall durchsuchen, filtern, nach Programm gruppiert anzeigen, bearbeiten,
  ein- und ausschalten, löschen
- **Programm-Ansicht:** alles zu einem Programm auf einer Seite – Status („blockiert“, „darf ins Netz“ …), Signatur,
  Verdachts-Hinweise, offene Verbindungen, Regeln, Protokoll; erlauben oder blockieren mit einem Klick
- **Schnellsuche (Strg+K):** Programme, Regeln, Adressen, Einstellungen und Befehle (Modus wechseln, Spielmodus …)
- **Wächter:** meldet Regeln, die Installer oder andere Programme anlegen, ändern oder löschen; übernehmen oder rückgängig machen
- **Hash-Schutz:** Verändert sich ein freigegebenes Programm, wird die Freigabe ausgesetzt. Updates mit gültiger
  Signatur desselben Herausgebers gehen durch.
- **Verdachts-Hinweise:** getarnte Systemprogramme (z. B. `svchost.exe` außerhalb von System32, `scvhost.exe`),
  unsignierte Programme aus Downloads/Temp/AppData/Papierkorb, missbrauchbare Windows-Werkzeuge (PowerShell,
  certutil, mshta …) und nachweislich veränderte Signaturen. „Gefahr“ wird auf Wunsch sofort blockiert (offene
  IPv4-Verbindungen werden getrennt), „Warnung“ führt zu einer roten Nachfrage. Verdächtiges wird nie automatisch
  gelernt oder freigegeben. Ein Verbindungs-Scan alle 10 s erkennt das auch in den Modi „Vieles erlauben“ und „Lernmodus“.
- **Defender-Prüfung per Klick** im Nachfrage-Fenster (`MpCmdRun -Scan -ScanType 3`, nur melden, nichts löschen)
- **Blocklisten bekannter Schad-Server:** Spamhaus DROP und abuse.ch Feodo Tracker (plus eigene Listen-URLs) werden
  täglich geladen (WinHTTP) und als Block-Regeln mit je höchstens 1000 Adressbereichen gesetzt – ein- und ausgehend,
  in allen Modi außer „Aus“. Block-Regeln gewinnen in der Windows-Firewall gegen Erlauben-Regeln. Bestehende
  Verbindungen zu gelisteten Adressen werden getrennt (IPv4), Treffer stehen im Protokoll als „Schad-Server“.
  Heimnetz-, Loopback- und riesige Bereiche aus fehlerhaften Listen werden verworfen. Der Dienst bekommt dafür eine
  eigene Freigabe (TCP 80/443). Zwischenspeicher: `C:\ProgramData\Torwacht\blocklists`.
- **Auswertung:** Tagesstatistik (Datenmenge je Programm und Land, neue Verbindungen, Sperren; 62 Tage, keine
  Inhalte) mit Bericht über 7 oder 30 Tage: Tagesverlauf, Top-Programme, Länder, „neu online“, am häufigsten blockiert.
- **Verhaltens-Warnungen:** auffällige Uploads (viel gesendet, wenig empfangen in 15 Minuten; Schwelle einstellbar,
  für unsignierte Programme höchstens 50 MB) und Beaconing (Verbindungsaufbauten zum selben Ziel in festen
  Abständen). Laut nur bei unsignierten/verdächtigen Programmen, sonst leise in der Auswertung. Datenquelle sind die
  ETW-Ereignisse von Kernel-Network (Senden/Empfangen/Verbinden mit Gegenstelle).
- **Länder:** DB-IP „IP to Country Lite“ (CC BY 4.0), monatlich geladen, lokal nachgeschlagen
  (`C:\ProgramData\Torwacht\geo`). Länderkürzel in Verbindungen, Protokoll, Nachfragen und Auswertung.
- **Spielmodus:** Läuft ein Programm im Vollbild (oder von Hand für 1 Stunde über das Infobereich-Symbol), hält die
  Oberfläche Nachfragen und Warnungen zurück und zeigt sie danach gesammelt. Ausnahme: Will das Programm im
  Vordergrund selbst ins Netz, fragt Torwacht trotzdem – sonst käme das Spiel nie online.
- **Aufräumen:** verwaiste, doppelte, abgelaufene und vergessene Regeln
- **Netzwerk-Profile:** Modus je Netzwerk (Name und/oder Art), der vorsichtigere gewinnt
- **Sicherung:** Schnappschüsse der kompletten Firewall (`netsh advfirewall export`), automatisch vor größeren
  Änderungen, Export und Import der Torwacht-Regeln

Verbrauch des Dienstes: etwa 18 MB privater Speicher und deutlich unter 1 % eines CPU-Kerns.

## Entwickeln

```powershell
cargo test -p torwacht-core                       # Logik-Tests
cargo run -p torwacht-dienst -- pruefen           # nur lesen: was sieht der Dienst? (ändert nichts)
cargo run -p torwacht-dienst -- blocklisten       # nur lesen: Listen laden und offene Verbindungen dagegen prüfen
cargo run -p torwacht-dienst -- konsole           # Dienst im Vordergrund (Administrator nötig)
cargo run -p torwacht -- --ohne-rechte            # Oberfläche ohne Adminrechte (zeigt „Dienst nicht erreichbar“)
```

Die Oberfläche lässt sich auch im Browser mit Testdaten entwickeln: `ui/index.html` bzw. `ui/prompt.html` über einen
lokalen Webserver öffnen, `index.html#rules` springt direkt auf eine Seite.

## Lizenz

MIT – siehe [LICENSE](LICENSE). Länderdaten: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0), werden zur Laufzeit
geladen und sind nicht Teil dieses Repositorys.
