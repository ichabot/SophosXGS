# rule-bulk

Legt Netzwerkobjekte, Dienste und Firewall-Regeln aus drei CSV-Dateien auf einer Sophos Firewall an. Gedacht für ein Grundregelwerk, das man einmal sauber ausrollt und danach in der GUI pflegt.

Voraussetzungen auf der Firewall: siehe [Haupt-README](../../README.md#voraussetzungen-auf-der-firewall).

Das Tool legt nur an. Bestehende Objekte und Regeln ändert oder löscht es nie.

## CSVs ausfüllen

Die drei `*.example.csv` kopieren und befüllen (Excel speichert mit `;`). Jede Datei darf fehlen, dann wird dieser Teil übersprungen. Zeilen mit `#` am Anfang und leere Zeilen werden ignoriert.

### hosts.csv

| Spalte    | Pflicht | Beschreibung                                                          |
|-----------|---------|-----------------------------------------------------------------------|
| `Name`    | ja      | Name des Objekts (max. 60 Zeichen, kein Komma)                        |
| `Type`    | nein    | `IP`, `Network` oder `Range`. Leer: wird aus Adresse und Maske erkannt |
| `Address` | ja      | IP, Netzadresse oder Bereich `10.0.0.10-10.0.0.20`                     |
| `Netmask` | bei Network | `255.255.255.0`, `24` oder `/24`                                   |

### services.csv

| Spalte     | Pflicht | Beschreibung                                              |
|------------|---------|-----------------------------------------------------------|
| `Name`     | ja      | Name des Dienstes                                         |
| `Protocol` | ja      | `TCP` oder `UDP`                                          |
| `Ports`    | ja      | Zielports, mehrere mit Komma, Bereiche als `49152:65535`  |

Mehrere Zeilen mit demselben Namen ergeben **ein** Dienstobjekt mit allen Einträgen. So lassen sich TCP und UDP mischen.

### rules.csv

| Spalte                | Pflicht | Beschreibung                                                     |
|-----------------------|---------|------------------------------------------------------------------|
| `Name`                | ja      | Regelname (max. 60 Zeichen, kein Komma)                          |
| `Action`              | ja      | `Accept`, `Drop` oder `Reject`                                   |
| `SourceZones`         | nein    | Quellzonen, mehrere mit Komma. Leer = Any                        |
| `SourceNetworks`      | nein    | Quellnetze (Objektnamen). Leer = Any                             |
| `DestinationZones`    | nein    | Zielzonen. Leer = Any                                            |
| `DestinationNetworks` | nein    | Zielnetze (Objektnamen). Leer = Any                              |
| `Services`            | nein    | Dienste oder Dienstgruppen. Leer = Any                           |
| `Log`                 | nein    | `Enable` (Standard) oder `Disable`                               |
| `Status`              | nein    | `Enable` (Standard) oder `Disable`                               |
| `WebFilter`           | nein    | Name einer Webfilter-Richtlinie                                  |
| `IPS`                 | nein    | Name einer IPS-Richtlinie                                        |
| `Description`         | nein    | Beschreibung der Regel                                           |

Die Regeln landen in der Reihenfolge der CSV auf der Firewall. Netze und Dienste dürfen aus den eigenen CSVs stammen oder schon auf der Firewall existieren (z. B. `HTTP`, `HTTPS`).

Zonen und Netze einer Regel wirken zusammen: Die Regel greift nur, wenn Zone **und** Netz passen.

## Ausführen

```powershell
cd tools\rule-bulk

# 1. Trockenlauf: CSVs prüfen, Request-XMLs nach .\output schreiben, nichts senden
.\Invoke-XgsRuleBulk.ps1 -DryRun

# 2. Bestand sichern (liest nur)
.\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -DumpExisting

# 3. Anlegen, alle Regeln zunächst deaktiviert, in einer eigenen Gruppe ganz oben
.\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -RuleGroup 'Basis' -AllDisabled
```

Danach die Regeln in der GUI prüfen und einschalten.

## Parameter

| Parameter               | Zweck                                                                                   |
|-------------------------|-----------------------------------------------------------------------------------------|
| `-Firewall`             | IP/Hostname, optional mit `:Port`                                                       |
| `-HostCsv` `-ServiceCsv` `-RuleCsv` | Andere Dateien als `.\hosts.csv`, `.\services.csv`, `.\rules.csv`           |
| `-Credential`           | PSCredential übergeben statt Abfrage                                                    |
| `-DryRun`               | Nur prüfen und XML erzeugen                                                             |
| `-Position`             | `Top` (Standard) oder `Bottom`: wohin die erste Regel kommt, der Rest folgt dahinter    |
| `-AfterRule`            | Name einer bestehenden Regel, hinter der die neuen Regeln eingefügt werden              |
| `-RuleGroup`            | Neue Regelgruppe, in die alle Regeln der CSV gelegt werden                              |
| `-AllDisabled`          | Alle Regeln deaktiviert anlegen, egal was in `Status` steht                             |
| `-BatchSize`            | Hosts bzw. Dienste pro Request (Standard 20). Regeln gehen immer einzeln                |
| `-SkipCertificateCheck` | Selbstsigniertes Admin-Zertifikat akzeptieren                                           |
| `-DumpExisting`         | Regeln, Regelgruppen, Hosts, Dienste und Zonen als XML nach `.\output` speichern        |

## Verhalten

- **Vorabprüfung vor der ersten Änderung:** Jede Zone, jedes Netz und jeder Dienst, auf den eine Regel verweist, muss in den CSVs oder auf der Firewall vorhanden sein. Fehlt etwas, bricht das Skript ab und ändert nichts.
- **Gleicher Name, anderer Inhalt:** Existiert ein Host oder Dienst schon mit abweichenden Werten, bricht das Skript ab. So verweist keine Regel auf ein Objekt, das etwas anderes bedeutet als in der CSV.
- **Gleicher Name, gleicher Inhalt** und bereits vorhandene Regeln werden übersprungen. Ein erneuter Lauf ist daher unkritisch.
- **Regeln einzeln und verkettet:** Die erste Regel kommt an die gewählte Position, jede weitere direkt hinter die vorige. Schlägt eine Regel fehl, hält das Skript an. Nach der Korrektur einfach neu starten, es setzt hinter der letzten vorhandenen Regel fort.
- **Regelgruppe:** Wird nur neu angelegt. Eine bestehende Gruppe bleibt unverändert.
- NAT-Regeln, Zonen und Gerätezugriff legt das Tool nicht an.
- Ergebnis: Konsole, `.\logs\run-*.log` und `.\logs\result-*.csv`. Exit-Code 1, wenn etwas fehlgeschlagen ist.

## Zurückbauen

Die Regelgruppe in der GUI markieren und löschen, damit sind alle Regeln weg. Hosts und Dienste ohne Verweis lassen sich danach unter *Hosts und Dienste* löschen.

## Fehlersuche

- **Status 500 bei einer Regel**: `/log/apiparser.log` auf der Firewall prüfen. Häufige Ursache ist ein Name einer Webfilter- oder IPS-Richtlinie, den es so nicht gibt.
- **Schema passt nicht zur Firmware**: Eine Regel in der GUI anlegen, `-DumpExisting` ausführen und `output\existing-*-FirewallRule.xml` mit `output\dryrun-*-3-rules.xml` vergleichen. Abweichende Felder in `New-RuleXml` anpassen.
- **Reihenfolge-Warnung am Ende**: Die API hat die Regeln in anderer Reihenfolge geliefert als die CSV. In der GUI nachsehen und bei Bedarf dort umsortieren.
