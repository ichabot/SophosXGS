# rule-bulk

Legt Netzwerkobjekte, Hostgruppen, Dienste, Dienstgruppen, Firewall-Regeln und Regelgruppen auf einer Sophos Firewall an. Eingabe ist entweder eine **Regelwerk-Matrix** (Excel) oder drei CSV-Dateien.

Voraussetzungen auf der Firewall: siehe [Haupt-README](../../README.md#voraussetzungen-auf-der-firewall).

Das Tool legt nur an und löscht nie etwas. Einzige Änderung an Bestehendem: Eine vorhandene Regelgruppe wird um neue Regeln derselben Gruppe ergänzt.

## Matrix-Modus (empfohlen)

Die Excel-Datei braucht vier Blätter. Die Kopfzeile darf irgendwo stehen, das Tool sucht sie anhand der Spaltennamen. Ein fiktives Beispiel liegt in [`regelwerk.example.xlsx`](regelwerk.example.xlsx).

| Blatt | Pflichtspalten | Zweck |
|---|---|---|
| `Kommunikationsmatrix` | `Comm-ID`, `Status` | Fachliche Freigabe, eine Zeile je Kommunikationsbeziehung |
| `Regelwerk` | `Status`, `Rule-Group`, `Regelname`, `Aktion` sowie `Quell-Zone`, `Ziel-Zone`, `Quelle`, `Ziel`, `Dienst`, `Logging`, `Comm-ID (Ref.)`, `Zweck`, `Review-Datum` | Technische Regeln, werden 1:1 umgesetzt |
| `Objekte` | `Name`, `Typ` sowie `Adresse`, `Maske`, `Mitglieder`, `Beschreibung` | Host, Netz, Range oder Gruppe |
| `Dienste` | `Name`, `Typ` sowie `Protokoll`, `Ports`, `Mitglieder`, `Beschreibung` | Dienst oder Gruppe |

Regeln für die Umsetzung:

- Nur Zeilen im Blatt `Regelwerk` mit Status `Geplant` oder `Aktiv` werden umgesetzt (änderbar mit `-Status`).
- Jede Allow-Regel muss auf eine Comm-ID verweisen, die in der Kommunikationsmatrix ebenfalls `Geplant` oder `Aktiv` ist. Cleanup-Regeln (`DENY`) dürfen ohne Comm-ID sein.
- Die Beschreibung der Regel auf der Firewall wird `<Comm-ID> | <Zweck> | Review <Datum>`.
- `Aktion`: `ALLOW` oder `DENY` (oder Accept/Drop/Reject). `Logging`: `Ja`/`Nein`.
- `Any`, `-` oder ein leeres Feld bedeuten keine Einschränkung. Mehrere Werte in einer Zelle mit Komma oder Zeilenumbruch trennen.
- Gruppen dürfen keine Gruppen enthalten (Vorgabe der Firewall).
- Regelnamen müssen auf der Firewall eindeutig sein, auch über Regelgruppen hinweg.
- Weichen Zonennamen der Matrix von der Firewall ab, hilft `-ZoneMap @{ GUEST = 'GAST' }`.

```powershell
cd tools\rule-bulk

# 1. Trockenlauf: Matrix prüfen, Request-XMLs nach .\output schreiben, nichts senden
.\Invoke-XgsRuleBulk.ps1 -Matrix C:\Kunden\Muster\Regelwerk.xlsx -DryRun

# 2. Bestand sichern (liest nur)
.\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -DumpExisting

# 3. Anlegen, alle Regeln zunächst deaktiviert
.\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -Matrix C:\Kunden\Muster\Regelwerk.xlsx -AllDisabled
```

Danach die Regeln in der GUI prüfen und einschalten. Excel muss auf dem Rechner nicht installiert sein. Die Datei darf beim Lauf geöffnet sein, gelesen wird der zuletzt gespeicherte Stand.

## CSV-Modus

Die drei `*.example.csv` kopieren und befüllen (Excel speichert mit `;`). Jede Datei darf fehlen. Zeilen mit `#` am Anfang und leere Zeilen werden ignoriert.

**hosts.csv:** `Name`, `Type` (`IP`, `Network`, `Range`, `Group`; leer = automatisch), `Address`, `Netmask` (`255.255.255.0`, `24` oder `/24`), `Members` (nur bei Gruppen), optional `Description`.

**services.csv:** `Name`, `Protocol` (`TCP`, `UDP` oder `Group`), `Ports` (bei Gruppen die Mitglieder), optional `Members`, `Description`. Mehrere Zeilen mit demselben Namen ergeben **ein** Dienstobjekt mit allen Einträgen, so lassen sich TCP und UDP mischen.

**rules.csv:**

| Spalte | Pflicht | Beschreibung |
|---|---|---|
| `Name` | ja | Regelname (max. 60 Zeichen, kein Komma) |
| `Action` | ja | `Accept`, `Drop` oder `Reject` |
| `SourceZones`, `SourceNetworks`, `DestinationZones`, `DestinationNetworks`, `Services` | nein | mehrere Werte mit Komma, leer = Any |
| `Log`, `Status` | nein | `Enable` (Standard) oder `Disable` |
| `WebFilter`, `IPS` | nein | Name einer Webfilter- bzw. IPS-Richtlinie |
| `Description` | nein | Beschreibung |
| `RuleGroup` | nein | Regelgruppe dieser Regel, sonst `-RuleGroup` |

## Reihenfolge und Regelgruppen

- Die Regeln werden nach Regelgruppe gebündelt, in der Reihenfolge, in der die Gruppen zum ersten Mal vorkommen. Innerhalb einer Gruppe gilt die Reihenfolge der Eingabe.
- Die erste Regel kommt an `-Position` (`Top` oder `Bottom`) bzw. hinter `-AfterRule`, jede weitere direkt hinter die vorige.
- Endet eine Gruppe nicht mit einer Drop-/Reject-Regel, gibt das Tool eine Warnung aus.
- Bestehendes Regelwerk behalten und Neues darunter: `-Position Bottom -AllDisabled`. Sperrregeln, die vor dem Bestand greifen müssen, in einem eigenen Lauf mit `-IncludeGroup <Gruppe> -Position Top` anlegen und im zweiten Lauf mit `-ExcludeGroup <Gruppe>` auslassen.
- Existiert eine Regelgruppe schon, ergänzt das Tool nur die fehlenden Regeln. Jede neue Regel landet direkt hinter ihrem Vorgänger aus der Eingabe, also vor der Cleanup-Regel der Gruppe. Bestehende Mitglieder bleiben unverändert. So lassen sich später freigegebene Zeilen der Matrix einfach mit einem neuen Lauf nachziehen.

## Parameter

| Parameter | Zweck |
|---|---|
| `-Firewall` | IP/Hostname, optional mit `:Port` |
| `-Matrix` | Excel-Datei, schaltet in den Matrix-Modus |
| `-Status` | Statuswerte, die umgesetzt werden (Standard `Geplant`, `Aktiv`) |
| `-ZoneMap` | Zonennamen umsetzen, z. B. `@{ GUEST = 'GAST' }` |
| `-HostCsv` `-ServiceCsv` `-RuleCsv` | Andere Dateien als `.\hosts.csv`, `.\services.csv`, `.\rules.csv` |
| `-Credential` | PSCredential übergeben statt Abfrage |
| `-DryRun` | Nur prüfen und XML erzeugen |
| `-Position` | `Top` (Standard) oder `Bottom` |
| `-AfterRule` | Name einer bestehenden Regel, hinter der eingefügt wird |
| `-RuleGroup` | Regelgruppe für Regeln ohne eigene Angabe |
| `-IncludeGroup` | Nur Regeln dieser Regelgruppen anlegen (Platzhalter `*`). Objekte und Dienste kommen immer vollständig |
| `-ExcludeGroup` | Regeln dieser Regelgruppen auslassen (Platzhalter `*`) |
| `-AllDisabled` | Alle Regeln deaktiviert anlegen |
| `-BatchSize` | Objekte pro Request (Standard 20). Regeln gehen immer einzeln |
| `-SkipCertificateCheck` | Selbstsigniertes Admin-Zertifikat akzeptieren |
| `-DumpExisting` | Regeln, Regelgruppen, Hosts, Gruppen, Dienste und Zonen als XML nach `.\output` speichern |

## Verhalten

- **Vorabprüfung vor der ersten Änderung:** Jede Zone, jedes Netz, jede Gruppe und jeder Dienst, auf den eine Regel oder Gruppe verweist, muss in der Eingabe oder auf der Firewall vorhanden sein. Fehlt etwas, bricht das Skript ab und ändert nichts.
- **Gleicher Name, anderer Inhalt:** Existiert ein Objekt oder eine Gruppe schon mit abweichenden Werten, bricht das Skript ab.
- **Gleicher Name, gleicher Inhalt** und vorhandene Regeln werden übersprungen. Ein erneuter Lauf ist unkritisch.
- **Reihenfolge beim Anlegen:** Hosts/Netze, Hostgruppen, Dienste, Dienstgruppen, Regeln, Regelgruppen.
- **Regeln einzeln und verkettet:** Schlägt eine Regel fehl, hält das Skript an. Nach der Korrektur einfach neu starten.
- NAT-Regeln, Zonen und Gerätezugriff legt das Tool nicht an.
- Ergebnis: Konsole, `.\logs\run-*.log` und `.\logs\result-*.csv`. Exit-Code 1, wenn etwas fehlgeschlagen ist.

## Zurückbauen

Die Regelgruppen in der GUI markieren und löschen, damit sind alle Regeln weg. Danach lassen sich Gruppen, Hosts und Dienste ohne Verweis unter *Hosts und Dienste* löschen.

## Fehlersuche

- **Status 500 bei einer Regel**: `/log/apiparser.log` auf der Firewall prüfen. Häufige Ursache ist ein Name einer Webfilter- oder IPS-Richtlinie, den es so nicht gibt.
- **Schema passt nicht zur Firmware**: Eine Regel in der GUI anlegen, `-DumpExisting` ausführen und `output\existing-*-FirewallRule.xml` mit `output\dryrun-*-5-rules.xml` vergleichen.
- **Reihenfolge-Warnung am Ende**: Die API hat die Regeln in anderer Reihenfolge geliefert als die Eingabe. In der GUI nachsehen und bei Bedarf dort umsortieren.
