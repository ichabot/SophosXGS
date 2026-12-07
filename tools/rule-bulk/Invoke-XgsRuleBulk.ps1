<#
.SYNOPSIS
    Legt Netzwerkobjekte, Objektgruppen, Dienste, Dienstgruppen, Firewall-Regeln
    und Regelgruppen per XML-API auf einer Sophos Firewall (XGS / SFOS) an.

.DESCRIPTION
    Zwei Eingabewege:

      CSV-Modus     hosts.csv, services.csv, rules.csv (jede Datei optional)
      Matrix-Modus  -Matrix <Datei.xlsx> mit den Blaettern
                    Kommunikationsmatrix, Regelwerk, Objekte, Dienste
                    Umgesetzt werden nur Zeilen im Blatt Regelwerk mit einem Status aus
                    -Status (Standard: Geplant, Aktiv). Jede Regel muss auf eine Comm-ID
                    der Kommunikationsmatrix verweisen, die selbst Geplant oder Aktiv ist.
                    Ausgenommen sind Cleanup-Regeln (Aktion DENY, Comm-ID leer oder Gedankenstrich).

    Ablauf:
      1. Eingaben einlesen und pruefen (Pflichtfelder, IPs, Ports, Dubletten, Verweise)
      2. Login an der API testen
      3. Bestand lesen (Zonen, Hosts, Gruppen, Dienste, Regeln, Regelgruppen)
      4. Vorabpruefung: Jede Zone, jedes Netz, jede Gruppe und jeder Dienst, auf den eine
         Regel verweist, muss in der Eingabe oder auf der Firewall vorhanden sein.
         Gleichnamige Objekte mit abweichendem Inhalt fuehren zum Abbruch.
         Bis hierhin wird nichts geaendert.
      5. Anlegen: Hosts/Netze, Hostgruppen, Dienste, Dienstgruppen, Regeln, Regelgruppen.
         Regeln werden einzeln und verkettet in der Reihenfolge der Eingabe angelegt,
         gebuendelt nach Regelgruppe.

    Vorhandenes mit gleichem Namen (und bei Objekten gleichem Inhalt) wird uebersprungen.
    Ein erneuter Lauf ist daher unkritisch. Das Skript loescht nie etwas. Einzige Aenderung an
    Bestehendem: Eine vorhandene Regelgruppe wird um neue Regeln derselben Gruppe ergaenzt.

    Mit -DryRun wird keine Verbindung aufgebaut. Das Skript prueft nur die Eingaben und
    schreibt die erzeugten Request-XMLs (ohne Zugangsdaten) nach .\output.

.PARAMETER Firewall
    Hostname oder IP der Firewall, optional mit Port (Standard 4444).

.PARAMETER Matrix
    Excel-Datei (.xlsx) im Format der Regelwerk-Matrix. Schaltet in den Matrix-Modus.

.PARAMETER Status
    Matrix-Modus: Statuswerte im Blatt Regelwerk, die umgesetzt werden. Standard: Geplant, Aktiv.

.PARAMETER ZoneMap
    Zonennamen aus der Eingabe auf andere Namen der Firewall abbilden,
    z. B. @{ GUEST = 'GAST' }.

.PARAMETER HostCsv
    CSV mit Netzwerkobjekten und Hostgruppen. Standard: hosts.csv im Tool-Ordner. Darf fehlen.

.PARAMETER ServiceCsv
    CSV mit Diensten und Dienstgruppen. Standard: services.csv im Tool-Ordner. Darf fehlen.

.PARAMETER RuleCsv
    CSV mit Firewall-Regeln. Standard: rules.csv im Tool-Ordner. Darf fehlen.

.PARAMETER Credential
    API-Benutzer. Ohne Angabe wird interaktiv abgefragt.

.PARAMETER DryRun
    Nur pruefen und XML erzeugen, nichts an die Firewall senden.

.PARAMETER Position
    Wohin die erste Regel kommt: Top (Standard) oder Bottom. Alle weiteren Regeln
    folgen direkt dahinter.

.PARAMETER AfterRule
    Name einer bestehenden Regel. Die neuen Regeln werden direkt dahinter eingefuegt.
    Hat Vorrang vor -Position.

.PARAMETER RuleGroup
    Regelgruppe fuer alle Regeln, die keine eigene Regelgruppe angeben.

.PARAMETER IncludeGroup
    Nur Regeln dieser Regelgruppen anlegen (Platzhalter * erlaubt), z. B. 'GRP-VSNFD'.
    Objekte und Dienste werden immer vollstaendig angelegt.

.PARAMETER ExcludeGroup
    Regeln dieser Regelgruppen auslassen (Platzhalter * erlaubt).

.PARAMETER AllDisabled
    Alle Regeln deaktiviert anlegen. Zum gefahrlosen Ausrollen: erst in der GUI pruefen,
    dann einschalten.

.PARAMETER BatchSize
    Anzahl Objekte pro API-Request. Standard: 20. Regeln gehen immer einzeln.

.PARAMETER SkipCertificateCheck
    Zertifikat der Firewall nicht pruefen (selbstsigniertes Admin-Zertifikat).

.PARAMETER DumpExisting
    Speichert vorhandene Regeln, Regelgruppen, Hosts, Gruppen, Dienste und Zonen als XML
    nach .\output und beendet sich danach.

.EXAMPLE
    .\Invoke-XgsRuleBulk.ps1 -Matrix .\Regelwerk.xlsx -ZoneMap @{ GUEST = 'GAST' } -DryRun

.EXAMPLE
    .\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -Matrix .\Regelwerk.xlsx -AllDisabled

.EXAMPLE
    .\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -Matrix .\Regelwerk.xlsx -IncludeGroup 'GRP-Sperre' -Position Top
    .\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -Matrix .\Regelwerk.xlsx -ExcludeGroup 'GRP-Sperre' -Position Bottom -AllDisabled

    Sperrregeln aktiv ganz oben, alles andere deaktiviert unter den Bestand.

.EXAMPLE
    .\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -RuleGroup 'Basis' -AllDisabled
#>
[CmdletBinding()]
param(
    [string]$Firewall,
    [string]$Matrix,
    [string[]]$Status = @('Geplant', 'Aktiv'),
    [hashtable]$ZoneMap = @{},
    [string]$HostCsv    = (Join-Path $PSScriptRoot 'hosts.csv'),
    [string]$ServiceCsv = (Join-Path $PSScriptRoot 'services.csv'),
    [string]$RuleCsv    = (Join-Path $PSScriptRoot 'rules.csv'),
    [System.Management.Automation.PSCredential]$Credential,
    [switch]$DryRun,
    [ValidateSet('Top', 'Bottom')][string]$Position = 'Top',
    [string]$AfterRule,
    [string]$RuleGroup,
    [string[]]$IncludeGroup,
    [string[]]$ExcludeGroup,
    [switch]$AllDisabled,
    [ValidateRange(1, 100)][int]$BatchSize = 20,
    [switch]$SkipCertificateCheck,
    [switch]$DumpExisting
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:ExitCode = 0

Import-Module (Join-Path $PSScriptRoot '..\..\modules\XgsApi\XgsApi.psm1') -Force -DisableNameChecking

$OutDir = Join-Path $PSScriptRoot 'output'
$LogDir = Join-Path $PSScriptRoot 'logs'
$Stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
Start-XgsLog -Path (Join-Path $LogDir "run-$Stamp.log")
$script:Bound = @($PSBoundParameters.Keys)
$script:Dash  = [string][char]0x2014   # Gedankenstrich, wie ihn die Matrix fuer "kein Wert" nutzt

# ---------------------------------------------------------------------------
# Allgemeine Helfer
# ---------------------------------------------------------------------------

function Get-Field {
    # Feld einer Zeile als getrimmter Text, '' wenn Spalte fehlt oder leer ist
    param($Row, [string]$Name)
    if ($Row.PSObject.Properties.Name -contains $Name -and $null -ne $Row.$Name) { return ([string]$Row.$Name).Trim() }
    return ''
}

function Split-List {
    # "A, B|C" oder mehrzeilig -> A, B, C. Leer, "Any", "-" oder Gedankenstrich bedeutet: keine Einschraenkung.
    param([string]$Value)
    $items = @($Value -split '[,|;\r\n]' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($items.Count -eq 1 -and ($items[0] -match '^(Any|-)$' -or $items[0] -eq $script:Dash)) { return }
    return $items
}

function ConvertTo-OnOff {
    # Enable/Disable aus freien Eingaben, $null bei unbekanntem Wert
    param([string]$Value, [string]$Default)
    if ($Value -eq '') { return $Default }
    if ($Value -match '^(enable|enabled|on|ja|yes|1|true|an)$') { return 'Enable' }
    if ($Value -match '^(disable|disabled|off|nein|no|0|false|aus)$') { return 'Disable' }
    return $null
}

function ConvertTo-Action {
    param([string]$Value)
    switch -Regex ($Value) {
        '^(accept|allow|erlauben)$' { return 'Accept' }
        '^(drop|deny|verwerfen)$'   { return 'Drop' }
        '^(reject|ablehnen)$'       { return 'Reject' }
    }
    return $null
}

function Get-NodeText {
    param($Node, [string]$Path)
    $n = $Node.SelectSingleNode($Path)
    if ($n) { return $n.InnerText.Trim() }
    return ''
}

function Get-IPv4Number {
    param([string]$Ip)
    $p = $Ip.Split('.')
    return ([uint32]$p[0] -shl 24) -bor ([uint32]$p[1] -shl 16) -bor ([uint32]$p[2] -shl 8) -bor [uint32]$p[3]
}

function Test-ObjectName {
    param([string]$Name, [string]$Where, [System.Collections.Generic.List[string]]$Errors)
    if ($Name.Length -gt 60 -or $Name.Contains(',') -or $Name -match '^[#,]') {
        $Errors.Add("${Where}: Name '$Name' zu lang (max. 60), enthaelt ein Komma oder beginnt mit #")
    }
}

function Resolve-InputPath {
    # Standardpfad darf fehlen (dann leer). Ein ausdruecklich angegebener Pfad muss existieren.
    param([string]$Path, [string]$ParamName)
    if (Test-Path $Path) { return $true }
    if ($script:Bound -contains $ParamName) { throw "Datei nicht gefunden: $Path" }
    return $false
}

function Resolve-Zone {
    param([string]$Zone)
    if ($ZoneMap.ContainsKey($Zone)) { return [string]$ZoneMap[$Zone] }
    return $Zone
}

# ---------------------------------------------------------------------------
# Excel lesen (ohne Excel und ohne Zusatzmodul)
# ---------------------------------------------------------------------------

function Get-XlsxColumnIndex {
    param([string]$Ref)
    $letters = ($Ref -replace '\d', '').ToUpper()
    $n = 0
    foreach ($ch in $letters.ToCharArray()) { $n = $n * 26 + ([int][char]$ch - 64) }
    return $n - 1
}

function Read-XlsxWorkbook {
    # Liefert Hashtable Blattname -> Liste von Zeilen (jede Zeile ein string[] ab Spalte A)
    param([string]$Path)
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $full = (Resolve-Path $Path).Path
    $zip  = [System.IO.Compression.ZipFile]::OpenRead($full)
    try {
        $readXml = {
            param([string]$EntryName)
            $e = $zip.GetEntry($EntryName)
            if (-not $e) { return $null }
            $sr = New-Object System.IO.StreamReader($e.Open())
            try { $x = New-Object System.Xml.XmlDocument; $x.LoadXml($sr.ReadToEnd()); return , $x } finally { $sr.Dispose() }
        }
        $wb   = & $readXml 'xl/workbook.xml'
        $rels = & $readXml 'xl/_rels/workbook.xml.rels'
        if (-not $wb -or -not $rels) { throw "Keine gueltige .xlsx-Datei: $Path" }

        $shared = New-Object System.Collections.Generic.List[string]
        $sst = & $readXml 'xl/sharedStrings.xml'
        if ($sst) {
            foreach ($si in $sst.DocumentElement.ChildNodes) {
                if ($si.LocalName -ne 'si') { continue }
                $txt = (@($si.SelectNodes('.//*[local-name()="t"]') | ForEach-Object { $_.InnerText }) -join '')
                $shared.Add($txt)
            }
        }

        $relMap = @{}
        foreach ($r in $rels.DocumentElement.ChildNodes) {
            if ($r.LocalName -eq 'Relationship') { $relMap[$r.GetAttribute('Id')] = $r.GetAttribute('Target') }
        }

        $result = [ordered]@{}
        foreach ($s in $wb.SelectNodes('//*[local-name()="sheet"]')) {
            $rid    = $s.GetAttribute('id', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships')
            $target = $relMap[$rid] -replace '^/', ''
            if ($target -notmatch '^xl/') { $target = "xl/$target" }
            $doc  = & $readXml $target
            $rows = New-Object System.Collections.Generic.List[object]
            if ($doc) {
                foreach ($row in $doc.SelectNodes('//*[local-name()="sheetData"]/*[local-name()="row"]')) {
                    $rIdx = [int]$row.GetAttribute('r') - 1
                    while ($rows.Count -lt $rIdx) { $rows.Add([string[]]@()) }
                    $cells = @{}
                    $max = -1
                    foreach ($c in $row.ChildNodes) {
                        if ($c.LocalName -ne 'c') { continue }
                        $col = Get-XlsxColumnIndex $c.GetAttribute('r')
                        $t   = $c.GetAttribute('t')
                        $val = ''
                        if ($t -eq 'inlineStr') {
                            $val = (@($c.SelectNodes('.//*[local-name()="t"]') | ForEach-Object { $_.InnerText }) -join '')
                        }
                        else {
                            $v = $c.SelectSingleNode('*[local-name()="v"]')
                            if ($v) { $val = if ($t -eq 's') { $shared[[int]$v.InnerText] } else { $v.InnerText } }
                        }
                        $cells[$col] = $val
                        if ($col -gt $max) { $max = $col }
                    }
                    $arr = New-Object string[] ($max + 1)
                    foreach ($k in $cells.Keys) { $arr[$k] = $cells[$k] }
                    $rows.Add($arr)
                }
            }
            $result[$s.GetAttribute('name')] = $rows
        }
        return $result
    }
    finally { $zip.Dispose() }
}

function ConvertFrom-XlsxSheet {
    # Sucht die Kopfzeile (erste Zeile, die alle Pflichtspalten enthaelt) und liefert Objekte
    param($Rows, [string]$SheetName, [string[]]$RequiredColumns)
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $hdr = @($Rows[$i] | ForEach-Object { if ($null -eq $_) { '' } else { $_.Trim() } })
        if (@($RequiredColumns | Where-Object { $hdr -notcontains $_ }).Count -eq 0) {
            $out = New-Object System.Collections.Generic.List[object]
            for ($j = $i + 1; $j -lt $Rows.Count; $j++) {
                $r = $Rows[$j]
                if (-not $r -or (($r | Where-Object { $_ }) -join '').Trim() -eq '') { continue }
                $o = [ordered]@{ _Line = $j + 1 }
                for ($k = 0; $k -lt $hdr.Count; $k++) {
                    if ($hdr[$k] -ne '' -and -not $o.Contains($hdr[$k])) { $o[$hdr[$k]] = if ($k -lt $r.Count -and $null -ne $r[$k]) { $r[$k] } else { '' } }
                }
                $out.Add([pscustomobject]$o)
            }
            return , $out.ToArray()
        }
    }
    throw "Blatt '$SheetName': Kopfzeile mit den Spalten $($RequiredColumns -join ', ') nicht gefunden"
}

# ---------------------------------------------------------------------------
# Eingaben in das interne Modell ueberfuehren
#   Host:    Name, Type (IP|Network|Range|Group), Address, Netmask, Start, End, Members, Description
#   Service: Name, Type (Service|Group), Entries, Members, Description
#   Rule:    Name, Group, Action, SrcZones, SrcNets, DstZones, DstNets, Services, Log, Status, ...
# ---------------------------------------------------------------------------

function New-HostItem {
    param([string]$Where, [string]$Name, [string]$Type, [string]$Addr, [string]$Mask, [string]$Members,
          [string]$Desc, [System.Collections.Generic.List[string]]$Errors)
    Test-ObjectName $Name $Where $Errors
    if ($Type -eq '') {
        $Type = if ($Members -ne '') { 'Group' } elseif ($Addr.Contains('-')) { 'Range' } elseif ($Mask -ne '') { 'Network' } else { 'IP' }
    }
    $h = [pscustomobject]@{ Name = $Name; Type = ''; Address = $Addr; Netmask = ''; Start = ''; End = ''; Members = @(); Description = $Desc }
    switch -Regex ($Type) {
        '^(IP|Host)$' {
            $h.Type = 'IP'
            if (-not (Test-XgsIPv4 $Addr)) { $Errors.Add("${Where}: Adresse '$Addr' ungueltig") }
        }
        '^(Network|Netz|Net)$' {
            $h.Type = 'Network'
            $m = if ($Mask -ne '') { ConvertTo-XgsNetmask $Mask } else { $null }
            if (-not (Test-XgsIPv4 $Addr)) { $Errors.Add("${Where}: Adresse '$Addr' ungueltig") }
            elseif (-not $m) { $Errors.Add("${Where}: Maske '$Mask' fehlt oder ist ungueltig") }
            else {
                $h.Netmask = $m
                if (((Get-IPv4Number $Addr) -band (Get-IPv4Number $m)) -ne (Get-IPv4Number $Addr)) {
                    $Errors.Add("${Where}: '$Addr' ist keine Netzadresse zur Maske $m")
                }
            }
        }
        '^(Range|IPRange|Bereich)$' {
            $h.Type = 'Range'
            $parts = @($Addr -split '-' | ForEach-Object { $_.Trim() })
            if ($parts.Count -ne 2 -or -not (Test-XgsIPv4 $parts[0]) -or -not (Test-XgsIPv4 $parts[1])) {
                $Errors.Add("${Where}: Bereich '$Addr' ungueltig (Format 10.0.0.10-10.0.0.20)")
            }
            else { $h.Start = $parts[0]; $h.End = $parts[1] }
        }
        '^(Group|Gruppe)$' {
            $h.Type = 'Group'
            $h.Members = @(Split-List $Members)
            if ($h.Members.Count -eq 0) { $Errors.Add("${Where}: Gruppe '$Name' ohne Mitglieder") }
        }
        default { $Errors.Add("${Where}: Typ '$Type' ungueltig (IP, Network, Range oder Group)") }
    }
    return $h
}

function Add-ServiceEntries {
    # Ports einer Zeile an ein Dienstobjekt anhaengen
    param($Svc, [string]$Proto, [string]$Ports, [string]$Where, [System.Collections.Generic.List[string]]$Errors)
    $Proto = $Proto.ToUpper()
    if ($Proto -notin 'TCP', 'UDP') { $Errors.Add("${Where}: Protokoll '$Proto' ungueltig (TCP oder UDP)"); return }
    foreach ($p in ($Ports -split '[,|]' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })) {
        if ($p -notmatch '^(\d{1,5})(?:\s*[:\-]\s*(\d{1,5}))?$') { $Errors.Add("${Where}: Port '$p' ungueltig (445 oder 49152:65535)"); continue }
        $a = [int]$Matches[1]
        $b = if ($Matches[2]) { [int]$Matches[2] } else { $a }
        if ($a -lt 1 -or $b -gt 65535 -or $a -gt $b) { $Errors.Add("${Where}: Port '$p' ausserhalb 1-65535"); continue }
        $entry = if ($a -eq $b) { "$Proto/$a" } else { "$Proto/${a}:$b" }
        if ($Svc.Entries -notcontains $entry) { $Svc.Entries += $entry }
    }
}

function Add-ServiceRow {
    # Zeile in die geordnete Dienst-Tabelle einsortieren. Mehrere Zeilen gleichen Namens = ein Objekt.
    param($Table, [string]$Name, [string]$Type, [string]$Proto, [string]$Ports, [string]$Members, [string]$Desc,
          [string]$Where, [System.Collections.Generic.List[string]]$Errors)
    if ($Name -eq '') { $Errors.Add("${Where}: Name ist leer"); return }
    Test-ObjectName $Name $Where $Errors
    $isGroup = ($Type -match '^(Group|Gruppe)$') -or ($Proto -match '^(Group|Gruppe)$')
    if (-not $Table.Contains($Name)) {
        $Table[$Name] = [pscustomobject]@{ Name = $Name; Type = $(if ($isGroup) { 'Group' } else { 'Service' }); Entries = @(); Members = @(); Description = $Desc }
    }
    $s = $Table[$Name]
    if (($s.Type -eq 'Group') -ne $isGroup) { $Errors.Add("${Where}: '$Name' ist teils Dienst, teils Gruppe"); return }
    if ($isGroup) {
        $m = @(Split-List $Members)
        if ($m.Count -eq 0) { $m = @(Split-List $Ports) }
        if ($m.Count -eq 0) { $Errors.Add("${Where}: Dienstgruppe '$Name' ohne Mitglieder") }
        $s.Members = @($s.Members + $m | Select-Object -Unique)
    }
    else { Add-ServiceEntries $s $Proto $Ports $Where $Errors }
}

function New-RuleItem {
    param([string]$Where, [string]$Name, [string]$Group, [string]$Action, [string]$SrcZones, [string]$SrcNets,
          [string]$DstZones, [string]$DstNets, [string]$Services, [string]$Log, [string]$State,
          [string]$WebFilter, [string]$IPS, [string]$Desc, [System.Collections.Generic.List[string]]$Errors)
    if ($Name -eq '') { $Errors.Add("${Where}: Regelname ist leer") }
    Test-ObjectName $Name $Where $Errors
    $act = ConvertTo-Action $Action
    if (-not $act) { $Errors.Add("${Where}: Aktion '$Action' ungueltig (Accept/ALLOW, Drop/DENY oder Reject)") }
    $l = ConvertTo-OnOff $Log 'Enable'
    $s = ConvertTo-OnOff $State 'Enable'
    if (-not $l) { $Errors.Add("${Where}: Logging '$Log' ungueltig") }
    if (-not $s) { $Errors.Add("${Where}: Status '$State' ungueltig") }
    if ($AllDisabled) { $s = 'Disable' }
    if ($Desc.Length -gt 255) { $Errors.Add("${Where}: Beschreibung laenger als 255 Zeichen") }
    if ($Group -ne '') { Test-ObjectName $Group $Where $Errors }
    return [pscustomobject]@{
        Name        = $Name
        Group       = $(if ($Group -ne '') { $Group } else { $RuleGroup })
        Action      = $act
        SrcZones    = @(Split-List $SrcZones | ForEach-Object { Resolve-Zone $_ })
        SrcNets     = @(Split-List $SrcNets)
        DstZones    = @(Split-List $DstZones | ForEach-Object { Resolve-Zone $_ })
        DstNets     = @(Split-List $DstNets)
        Services    = @(Split-List $Services)
        Log         = $l
        Status      = $s
        WebFilter   = $WebFilter
        IPS         = $IPS
        Description = $Desc
    }
}

function Import-CsvInput {
    param([System.Collections.Generic.List[string]]$Errors)
    $hosts = New-Object System.Collections.Generic.List[object]
    $svcs  = [ordered]@{}
    $rules = New-Object System.Collections.Generic.List[object]

    if (Resolve-InputPath $HostCsv 'HostCsv') {
        $line = 1
        foreach ($r in (Import-XgsCsv -Path $HostCsv -RequiredColumns 'Name')) {
            $line++
            $name = Get-Field $r 'Name'
            if ($name -eq '') { $Errors.Add("hosts Zeile ${line}: Name ist leer"); continue }
            $hosts.Add((New-HostItem "hosts Zeile $line" $name (Get-Field $r 'Type') (Get-Field $r 'Address') (Get-Field $r 'Netmask') (Get-Field $r 'Members') (Get-Field $r 'Description') $Errors))
        }
    }
    if (Resolve-InputPath $ServiceCsv 'ServiceCsv') {
        $line = 1
        foreach ($r in (Import-XgsCsv -Path $ServiceCsv -RequiredColumns 'Name', 'Protocol')) {
            $line++
            Add-ServiceRow $svcs (Get-Field $r 'Name') (Get-Field $r 'Type') (Get-Field $r 'Protocol') (Get-Field $r 'Ports') (Get-Field $r 'Members') (Get-Field $r 'Description') "services Zeile $line" $Errors
        }
    }
    if (Resolve-InputPath $RuleCsv 'RuleCsv') {
        $line = 1
        foreach ($r in (Import-XgsCsv -Path $RuleCsv -RequiredColumns 'Name', 'Action')) {
            $line++
            $rules.Add((New-RuleItem "rules Zeile $line" (Get-Field $r 'Name') (Get-Field $r 'RuleGroup') (Get-Field $r 'Action') `
                        (Get-Field $r 'SourceZones') (Get-Field $r 'SourceNetworks') (Get-Field $r 'DestinationZones') `
                        (Get-Field $r 'DestinationNetworks') (Get-Field $r 'Services') (Get-Field $r 'Log') (Get-Field $r 'Status') `
                        (Get-Field $r 'WebFilter') (Get-Field $r 'IPS') (Get-Field $r 'Description') $Errors))
        }
    }
    return @{ Hosts = $hosts.ToArray(); Services = @($svcs.Values); Rules = $rules.ToArray() }
}

function Import-MatrixInput {
    param([System.Collections.Generic.List[string]]$Errors)
    if (-not (Test-Path $Matrix)) { throw "Matrix nicht gefunden: $Matrix" }
    $book = Read-XlsxWorkbook -Path $Matrix
    foreach ($s in 'Kommunikationsmatrix', 'Regelwerk', 'Objekte', 'Dienste') {
        if (-not $book.Contains($s)) { throw "Matrix: Blatt '$s' fehlt (vorhanden: $(@($book.Keys) -join ', '))" }
    }

    $hosts = New-Object System.Collections.Generic.List[object]
    foreach ($r in (ConvertFrom-XlsxSheet $book['Objekte'] 'Objekte' @('Name', 'Typ'))) {
        $name = Get-Field $r 'Name'
        if ($name -eq '') { continue }
        $hosts.Add((New-HostItem "Objekte Zeile $($r._Line)" $name (Get-Field $r 'Typ') (Get-Field $r 'Adresse') (Get-Field $r 'Maske') (Get-Field $r 'Mitglieder') (Get-Field $r 'Beschreibung') $Errors))
    }

    $svcs = [ordered]@{}
    foreach ($r in (ConvertFrom-XlsxSheet $book['Dienste'] 'Dienste' @('Name', 'Typ'))) {
        $name = Get-Field $r 'Name'
        if ($name -eq '') { continue }
        Add-ServiceRow $svcs $name (Get-Field $r 'Typ') (Get-Field $r 'Protokoll') (Get-Field $r 'Ports') (Get-Field $r 'Mitglieder') (Get-Field $r 'Beschreibung') "Dienste Zeile $($r._Line)" $Errors
    }

    $comm = @{}
    foreach ($r in (ConvertFrom-XlsxSheet $book['Kommunikationsmatrix'] 'Kommunikationsmatrix' @('Comm-ID', 'Status'))) {
        $id = Get-Field $r 'Comm-ID'
        if ($id -eq '') { continue }
        if ($comm.ContainsKey($id)) { $Errors.Add("Kommunikationsmatrix: Comm-ID '$id' mehrfach") }
        $comm[$id] = Get-Field $r 'Status'
    }

    $rules = New-Object System.Collections.Generic.List[object]
    $skipped = 0
    foreach ($r in (ConvertFrom-XlsxSheet $book['Regelwerk'] 'Regelwerk' @('Status', 'Rule-Group', 'Regelname', 'Aktion'))) {
        $st = Get-Field $r 'Status'
        if ($Status -notcontains $st) { $skipped++; continue }
        $where = "Regelwerk Zeile $($r._Line)"
        $cid   = Get-Field $r 'Comm-ID (Ref.)'
        $act   = Get-Field $r 'Aktion'
        if ($cid -eq '' -or $cid -eq '-' -or $cid -eq $script:Dash) {
            if ((ConvertTo-Action $act) -ne 'Drop') { $Errors.Add("${where}: Allow-Regel ohne Comm-ID") }
            $cid = ''
        }
        elseif (-not $comm.ContainsKey($cid)) { $Errors.Add("${where}: Comm-ID '$cid' steht nicht in der Kommunikationsmatrix") }
        elseif ($Status -notcontains $comm[$cid]) { $Errors.Add("${where}: Comm-ID '$cid' hat in der Matrix den Status '$($comm[$cid])'") }

        $review = Get-Field $r 'Review-Datum'
        $desc = (@($cid, (Get-Field $r 'Zweck'), $(if ($review) { "Review $review" })) | Where-Object { $_ }) -join ' | '
        $rules.Add((New-RuleItem $where (Get-Field $r 'Regelname') (Get-Field $r 'Rule-Group') $act `
                    (Get-Field $r 'Quell-Zone') (Get-Field $r 'Quelle') (Get-Field $r 'Ziel-Zone') (Get-Field $r 'Ziel') `
                    (Get-Field $r 'Dienst') (Get-Field $r 'Logging') 'Enable' '' '' $desc $Errors))
    }
    Write-XgsLog "Matrix gelesen: $($comm.Count) Comm-IDs, $($rules.Count) Regel(n) mit Status $($Status -join '/'), $skipped Zeile(n) mit anderem Status uebersprungen"
    return @{ Hosts = $hosts.ToArray(); Services = @($svcs.Values); Rules = $rules.ToArray() }
}

function Test-InputModel {
    # Dubletten und interne Verweise pruefen
    param($Model, [System.Collections.Generic.List[string]]$Errors)
    $Model.Hosts | Group-Object Name | Where-Object Count -gt 1 | ForEach-Object { $Errors.Add("Objekt '$($_.Name)' mehrfach definiert") }
    $Model.Rules | Group-Object Name | Where-Object Count -gt 1 | ForEach-Object { $Errors.Add("Regelname '$($_.Name)' mehrfach (Regelnamen muessen auf der Firewall eindeutig sein)") }
    $hostNames  = @($Model.Hosts | ForEach-Object { $_.Name })
    $groupNames = @($Model.Hosts | Where-Object Type -eq 'Group' | ForEach-Object { $_.Name })
    $svcGroups  = @($Model.Services | Where-Object Type -eq 'Group' | ForEach-Object { $_.Name })
    $both = @($hostNames | Where-Object { @($Model.Services | ForEach-Object { $_.Name }) -contains $_ })
    foreach ($b in $both) { $Errors.Add("Name '$b' ist gleichzeitig Netzobjekt und Dienst") }
    foreach ($g in ($Model.Hosts | Where-Object Type -eq 'Group')) {
        foreach ($m in $g.Members) { if ($groupNames -contains $m) { $Errors.Add("Hostgruppe '$($g.Name)': Mitglied '$m' ist selbst eine Gruppe (nicht verschachtelbar)") } }
    }
    foreach ($g in ($Model.Services | Where-Object Type -eq 'Group')) {
        foreach ($m in $g.Members) { if ($svcGroups -contains $m) { $Errors.Add("Dienstgruppe '$($g.Name)': Mitglied '$m' ist selbst eine Gruppe (nicht verschachtelbar)") } }
    }
}

# ---------------------------------------------------------------------------
# XML-Bausteine
# ---------------------------------------------------------------------------

function New-ListXml {
    # <Outer><Inner>a</Inner><Inner>b</Inner></Outer>, leer wenn keine Werte (= Any)
    param([string]$Outer, [string]$Inner, [string[]]$Values, [string]$Indent = '      ')
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $items = ($Values | ForEach-Object { "$Indent  <$Inner>$(ConvertTo-XgsXmlText $_)</$Inner>" }) -join "`n"
    return "$Indent<$Outer>`n$items`n$Indent</$Outer>"
}

function New-HostXml {
    param($h)
    $n = ConvertTo-XgsXmlText $h.Name
    $d = ConvertTo-XgsXmlText $h.Description
    if ($h.Type -eq 'Group') {
        return "    <IPHostGroup transactionid=`"$n`">`n      <Name>$n</Name>`n      <Description>$d</Description>`n$(New-ListXml 'HostList' 'Host' $h.Members)`n      <IPFamily>IPv4</IPFamily>`n    </IPHostGroup>"
    }
    $body = switch ($h.Type) {
        'IP'      { "      <HostType>IP</HostType>`n      <IPAddress>$($h.Address)</IPAddress>" }
        'Network' { "      <HostType>Network</HostType>`n      <IPAddress>$($h.Address)</IPAddress>`n      <Subnet>$($h.Netmask)</Subnet>" }
        'Range'   { "      <HostType>IPRange</HostType>`n      <StartIPAddress>$($h.Start)</StartIPAddress>`n      <EndIPAddress>$($h.End)</EndIPAddress>" }
    }
    return "    <IPHost transactionid=`"$n`">`n      <Name>$n</Name>`n      <Description>$d</Description>`n      <IPFamily>IPv4</IPFamily>`n$body`n    </IPHost>"
}

function New-ServiceXml {
    param($s)
    $n = ConvertTo-XgsXmlText $s.Name
    $d = ConvertTo-XgsXmlText $s.Description
    if ($s.Type -eq 'Group') {
        return "    <ServiceGroup transactionid=`"$n`">`n      <Name>$n</Name>`n      <Description>$d</Description>`n$(New-ListXml 'ServiceList' 'Service' $s.Members)`n    </ServiceGroup>"
    }
    $details = ($s.Entries | ForEach-Object {
            $proto, $port = $_ -split '/', 2
            "        <ServiceDetail>`n          <SourcePort>1:65535</SourcePort>`n          <DestinationPort>$port</DestinationPort>`n          <Protocol>$proto</Protocol>`n        </ServiceDetail>"
        }) -join "`n"
    return "    <Services transactionid=`"$n`">`n      <Name>$n</Name>`n      <Description>$d</Description>`n      <Type>TCPorUDP</Type>`n      <ServiceDetails>`n$details`n      </ServiceDetails>`n    </Services>"
}

function New-RuleXml {
    # $Pos: Top, Bottom oder After. Bei After ist $Anchor der Name der Regel davor.
    param($r, [string]$Pos, [string]$Anchor)
    $n = ConvertTo-XgsXmlText $r.Name
    $head = New-Object System.Collections.Generic.List[string]
    $head.Add("    <FirewallRule transactionid=`"$n`">")
    $head.Add("      <Name>$n</Name>")
    $head.Add("      <Description>$(ConvertTo-XgsXmlText $r.Description)</Description>")
    $head.Add('      <IPFamily>IPv4</IPFamily>')
    $head.Add("      <Status>$($r.Status)</Status>")
    $head.Add("      <Position>$Pos</Position>")
    $head.Add('      <PolicyType>Network</PolicyType>')
    if ($Pos -eq 'After') { $head.Add("      <After>`n        <Name>$(ConvertTo-XgsXmlText $Anchor)</Name>`n      </After>") }
    $head.Add('      <NetworkPolicy>')
    $np = New-Object System.Collections.Generic.List[string]
    $np.Add("        <Action>$($r.Action)</Action>")
    $np.Add("        <LogTraffic>$($r.Log)</LogTraffic>")
    $np.Add('        <SkipLocalDestined>Disable</SkipLocalDestined>')
    # Reihenfolge wie im Export von SFOS 22.0
    foreach ($x in @((New-ListXml 'SourceZones' 'Zone' $r.SrcZones '        '), (New-ListXml 'DestinationZones' 'Zone' $r.DstZones '        '))) { if ($x) { $np.Add($x) } }
    $np.Add('        <Schedule>All The Time</Schedule>')
    foreach ($x in @((New-ListXml 'SourceNetworks' 'Network' $r.SrcNets '        '), (New-ListXml 'Services' 'Service' $r.Services '        '), (New-ListXml 'DestinationNetworks' 'Network' $r.DstNets '        '))) { if ($x) { $np.Add($x) } }
    if ($r.WebFilter -ne '') { $np.Add("        <WebFilter>$(ConvertTo-XgsXmlText $r.WebFilter)</WebFilter>") }
    if ($r.IPS -ne '')       { $np.Add("        <IntrusionPrevention>$(ConvertTo-XgsXmlText $r.IPS)</IntrusionPrevention>") }
    return (($head -join "`n") + "`n" + ($np -join "`n") + "`n      </NetworkPolicy>`n    </FirewallRule>")
}

function New-RuleGroupXml {
    param([string]$Name, [string[]]$Rules, [string]$Description = 'Angelegt per Invoke-XgsRuleBulk')
    $n = ConvertTo-XgsXmlText $Name
    return "    <FirewallRuleGroup transactionid=`"$n`">`n      <Name>$n</Name>`n      <Description>$(ConvertTo-XgsXmlText $Description)</Description>`n$(New-ListXml 'SecurityPolicyList' 'SecurityPolicy' $Rules)`n      <Policytype>Any</Policytype>`n    </FirewallRuleGroup>"
}

function Merge-RuleGroupList {
    # Bestehende Mitgliederliste einer Regelgruppe um neue Regeln ergaenzen.
    # Jede neue Regel kommt direkt hinter ihren Vorgaenger aus der Eingabe, ohne Vorgaenger an den Anfang.
    # Bestehende Mitglieder behalten ihre Reihenfolge.
    param([string[]]$Current, [string[]]$Wanted)
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($c in $Current) { $list.Add($c) }
    $prev = $null
    foreach ($w in $Wanted) {
        if (-not $list.Contains($w)) {
            $idx = if ($prev) { $list.IndexOf($prev) + 1 } else { 0 }
            $list.Insert($idx, $w)
        }
        $prev = $w
    }
    return , $list.ToArray()
}

function Get-RuleOrder {
    # Regeln nach Regelgruppe buendeln (Reihenfolge des ersten Auftretens), innerhalb der Gruppe wie eingegeben
    param($Rules)
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($r in $Rules) { $g = [string]$r.Group; if (-not $order.Contains($g)) { $order.Add($g) } }
    foreach ($g in $order) { $Rules | Where-Object { [string]$_.Group -eq $g } }
}

function Get-NextPosition {
    param([string]$Previous)
    if ($Previous) { return 'After', $Previous }
    if ($AfterRule) { return 'After', $AfterRule }
    return $Position, ''
}

# ---------------------------------------------------------------------------
# Vergleich mit dem Bestand
# ---------------------------------------------------------------------------

function Test-HostMatches {
    param($Node, $h)
    switch ($h.Type) {
        'IP'      { return ((Get-NodeText $Node 'HostType') -eq 'IP' -and (Get-NodeText $Node 'IPAddress') -eq $h.Address) }
        'Network' { return ((Get-NodeText $Node 'HostType') -eq 'Network' -and (Get-NodeText $Node 'IPAddress') -eq $h.Address -and (Get-NodeText $Node 'Subnet') -eq $h.Netmask) }
        'Range'   { return ((Get-NodeText $Node 'HostType') -eq 'IPRange' -and (Get-NodeText $Node 'StartIPAddress') -eq $h.Start -and (Get-NodeText $Node 'EndIPAddress') -eq $h.End) }
        'Group'   {
            $have = @($Node.SelectNodes('HostList/Host') | ForEach-Object { $_.InnerText.Trim() } | Sort-Object -Unique)
            return (($have -join '|') -eq (@($h.Members | Sort-Object -Unique) -join '|'))
        }
    }
    return $false
}

function Test-ServiceMatches {
    param($Node, $s)
    if ($s.Type -eq 'Group') {
        $have = @($Node.SelectNodes('ServiceList/Service') | ForEach-Object { $_.InnerText.Trim() } | Sort-Object -Unique)
        return (($have -join '|') -eq (@($s.Members | Sort-Object -Unique) -join '|'))
    }
    $have = @($Node.SelectNodes('ServiceDetails/ServiceDetail') | ForEach-Object {
            "$((Get-NodeText $_ 'Protocol').ToUpper())/$(Get-NodeText $_ 'DestinationPort')"
        } | Sort-Object -Unique)
    return (($have -join ' ') -eq (@($s.Entries | Sort-Object -Unique) -join ' '))
}

function Get-XgsNamedNodes {
    # Hashtable Name -> Knoten. "No. of records Zero." ergibt eine leere Tabelle.
    param([string]$Tag)
    $map = @{}
    foreach ($n in (Get-XgsObject -Tag $Tag)) {
        $name = Get-NodeText $n 'Name'
        if ($name -ne '') { $map[$name] = $n }
    }
    return $map
}

# ---------------------------------------------------------------------------
# Ablauf
# ---------------------------------------------------------------------------

if (-not $DumpExisting) {
    $errors = New-Object System.Collections.Generic.List[string]
    $model  = if ($Matrix) { Import-MatrixInput -Errors $errors } else { Import-CsvInput -Errors $errors }
    Test-InputModel -Model $model -Errors $errors
    if ($errors.Count -gt 0) {
        $errors | ForEach-Object { Write-XgsLog $_ 'ERROR' }
        throw "Die Eingaben enthalten $($errors.Count) Fehler. Abbruch."
    }
    $plainHosts = @($model.Hosts | Where-Object Type -ne 'Group')
    $hostGroups = @($model.Hosts | Where-Object Type -eq 'Group')
    $plainSvcs  = @($model.Services | Where-Object Type -ne 'Group')
    $svcGroups  = @($model.Services | Where-Object Type -eq 'Group')
    $rules      = @(Get-RuleOrder $model.Rules)
    if ($IncludeGroup -or $ExcludeGroup) {
        $all   = $rules.Count
        $rules = @($rules | Where-Object {
                $g = $_.Group
                (-not $IncludeGroup -or @($IncludeGroup | Where-Object { $g -like $_ }).Count -gt 0) -and
                (-not $ExcludeGroup -or @($ExcludeGroup | Where-Object { $g -like $_ }).Count -eq 0)
            })
        Write-XgsLog "Regelgruppen-Filter: $($rules.Count) von $all Regel(n) ausgewaehlt"
        if ($rules.Count -eq 0) { throw 'Der Regelgruppen-Filter trifft keine Regel.' }
    }
    if ($model.Hosts.Count + $model.Services.Count + $rules.Count -eq 0) { Write-XgsLog 'Die Eingaben enthalten keine Eintraege.' 'WARN'; return }
    Write-XgsLog ("Eingaben geprueft: {0} Netzobjekt(e), {1} Hostgruppe(n), {2} Dienst(e), {3} Dienstgruppe(n), {4} Regel(n)" -f `
            $plainHosts.Count, $hostGroups.Count, $plainSvcs.Count, $svcGroups.Count, $rules.Count) 'OK'
    if ($AllDisabled -and $rules.Count -gt 0) { Write-XgsLog 'Alle Regeln werden DEAKTIVIERT angelegt (-AllDisabled).' 'WARN' }

    # Hinweis, wenn eine Regelgruppe nicht mit einer Deny-Regel endet
    foreach ($g in ($rules | Group-Object Group)) {
        if ($g.Name -eq '') { continue }
        $last = $g.Group[-1]
        if ($last.Action -eq 'Accept') { Write-XgsLog "Regelgruppe '$($g.Name)' endet nicht mit einer Drop/Reject-Regel" 'WARN' }
    }

    $inHostNames = @($model.Hosts | ForEach-Object { $_.Name })
    $inSvcNames  = @($model.Services | ForEach-Object { $_.Name })
    $refZones    = @($rules | ForEach-Object { $_.SrcZones + $_.DstZones } | Sort-Object -Unique)
    $refNets     = @(@($rules | ForEach-Object { $_.SrcNets + $_.DstNets }) + @($hostGroups | ForEach-Object { $_.Members }) | Sort-Object -Unique)
    $refSvcs     = @(@($rules | ForEach-Object { $_.Services }) + @($svcGroups | ForEach-Object { $_.Members }) | Sort-Object -Unique)
}

if ($DryRun) {
    $write = {
        param([string]$Suffix, [string[]]$Xml)
        if (@($Xml).Count -eq 0) { return }
        Set-Content -Path (Join-Path $OutDir "dryrun-$Stamp-$Suffix.xml") -Encoding UTF8 `
            -Value (New-XgsRequestXml -NoLogin -Body "  <Set operation=`"add`">`n$($Xml -join "`n")`n  </Set>")
    }
    & $write '1-hosts'          @($plainHosts | ForEach-Object { New-HostXml $_ })
    & $write '2-hostgroups'     @($hostGroups | ForEach-Object { New-HostXml $_ })
    & $write '3-services'       @($plainSvcs  | ForEach-Object { New-ServiceXml $_ })
    & $write '4-servicegroups'  @($svcGroups  | ForEach-Object { New-ServiceXml $_ })
    $prev = ''
    $rx = foreach ($r in $rules) { $pos, $anchor = Get-NextPosition $prev; New-RuleXml $r $pos $anchor; $prev = $r.Name }
    & $write '5-rules' @($rx)
    & $write '6-rulegroups' @($rules | Where-Object { $_.Group } | Group-Object Group | ForEach-Object { New-RuleGroupXml $_.Name @($_.Group | ForEach-Object { $_.Name }) })

    if ($rules.Count) {
        $i = 0
        $rules | ForEach-Object {
            $i++
            [pscustomobject]@{
                Nr      = $i
                Gruppe  = $_.Group
                Name    = $_.Name
                Aktion  = $_.Action
                Quelle  = ((@($_.SrcZones) + @($_.SrcNets)) -join ', ')
                Ziel    = ((@($_.DstZones) + @($_.DstNets)) -join ', ')
                Dienste = $(if ($_.Services.Count) { $_.Services -join ', ' } else { 'Any' })
            }
        } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
    }
    $extNets = @($refNets | Where-Object { $inHostNames -notcontains $_ })
    $extSvcs = @($refSvcs | Where-Object { $inSvcNames -notcontains $_ })
    if ($refZones.Count) { Write-XgsLog "Diese Zonen muessen auf der Firewall existieren: $($refZones -join ', ')" }
    if ($extNets.Count)  { Write-XgsLog "Diese Netze stehen nicht in der Eingabe und muessen auf der Firewall existieren: $($extNets -join ', ')" 'WARN' }
    if ($extSvcs.Count)  { Write-XgsLog "Diese Dienste stehen nicht in der Eingabe und muessen auf der Firewall existieren: $($extSvcs -join ', ')" 'WARN' }
    Write-XgsLog "DryRun: Request-XMLs unter $OutDir abgelegt. Nichts gesendet." 'OK'
    return
}

if (-not $Firewall) { throw 'Parameter -Firewall fehlt (oder -DryRun verwenden).' }
Connect-XgsFirewall -Firewall $Firewall -Credential $Credential -SkipCertificateCheck:$SkipCertificateCheck

try {
    if ($DumpExisting) {
        foreach ($tag in 'FirewallRule', 'FirewallRuleGroup', 'IPHost', 'IPHostGroup', 'FQDNHost', 'Services', 'ServiceGroup', 'Zone') {
            $f = Join-Path $OutDir "existing-$Stamp-$tag.xml"
            (Get-XgsObject -Tag $tag -Raw).Save($f)
            Write-XgsLog "$tag gespeichert: $f" 'OK'
        }
        return
    }

    # ----- Bestand lesen ---------------------------------------------------
    Write-XgsLog 'Lese Bestand (Zonen, Hosts, Gruppen, Dienste, Regeln)'
    $fw = @{}
    foreach ($tag in 'Zone', 'IPHost', 'IPHostGroup', 'FQDNHost', 'FQDNHostGroup', 'Services', 'ServiceGroup', 'FirewallRule', 'FirewallRuleGroup') {
        $fw[$tag] = Get-XgsNamedNodes $tag
    }
    $fwNetObjs = @($fw.IPHost.Keys) + @($fw.IPHostGroup.Keys) + @($fw.FQDNHost.Keys) + @($fw.FQDNHostGroup.Keys)
    $fwSvcObjs = @($fw.Services.Keys) + @($fw.ServiceGroup.Keys)

    # ----- Vorabpruefung (aendert nichts) -----------------------------------
    $problems = New-Object System.Collections.Generic.List[string]
    $refZones | Where-Object { @($fw.Zone.Keys) -notcontains $_ } | ForEach-Object { $problems.Add("Zone '$_' existiert nicht auf der Firewall") }
    $refNets  | Where-Object { $inHostNames -notcontains $_ -and $fwNetObjs -notcontains $_ } | ForEach-Object { $problems.Add("Netz '$_' steht weder in der Eingabe noch auf der Firewall") }
    $refSvcs  | Where-Object { $inSvcNames -notcontains $_ -and $fwSvcObjs -notcontains $_ } | ForEach-Object { $problems.Add("Dienst '$_' steht weder in der Eingabe noch auf der Firewall") }
    foreach ($g in $hostGroups) {
        foreach ($m in $g.Members) { if ($fw.IPHostGroup.ContainsKey($m)) { $problems.Add("Hostgruppe '$($g.Name)': Mitglied '$m' ist auf der Firewall eine Gruppe") } }
    }
    if ($AfterRule -and -not $fw.FirewallRule.ContainsKey($AfterRule)) { $problems.Add("-AfterRule: Regel '$AfterRule' existiert nicht auf der Firewall") }

    $todo = @{}
    foreach ($job in @(
            @{ Key = 'Host';         Items = $plainHosts; Tag = 'IPHost';       Test = { param($n, $o) Test-HostMatches $n $o } },
            @{ Key = 'Hostgruppe';   Items = $hostGroups; Tag = 'IPHostGroup';  Test = { param($n, $o) Test-HostMatches $n $o } },
            @{ Key = 'Dienst';       Items = $plainSvcs;  Tag = 'Services';     Test = { param($n, $o) Test-ServiceMatches $n $o } },
            @{ Key = 'Dienstgruppe'; Items = $svcGroups;  Tag = 'ServiceGroup'; Test = { param($n, $o) Test-ServiceMatches $n $o } })) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($o in $job.Items) {
            $other = @{ IPHost = 'IPHostGroup'; IPHostGroup = 'IPHost'; Services = 'ServiceGroup'; ServiceGroup = 'Services' }[$job.Tag]
            if ($fw[$other].ContainsKey($o.Name)) { $problems.Add("$($job.Key) '$($o.Name)': Name ist auf der Firewall bereits als $other vergeben"); continue }
            if (-not $fw[$job.Tag].ContainsKey($o.Name)) { $list.Add($o); continue }
            if (& $job.Test $fw[$job.Tag][$o.Name] $o) { Write-XgsLog "$($job.Key) $($o.Name): existiert bereits mit gleichem Inhalt, uebersprungen" 'WARN' }
            else { $problems.Add("$($job.Key) '$($o.Name)' existiert bereits mit ANDEREM Inhalt") }
        }
        $todo[$job.Key] = @{ Tag = $job.Tag; Items = $list.ToArray() }
    }
    if ($problems.Count -gt 0) {
        $problems | ForEach-Object { Write-XgsLog $_ 'ERROR' }
        throw "Vorabpruefung: $($problems.Count) Problem(e). Es wurde nichts geaendert."
    }
    Write-XgsLog 'Vorabpruefung bestanden: alle Zonen, Netze und Dienste sind aufloesbar' 'OK'

    $results = New-Object System.Collections.Generic.List[object]
    $addResult = {
        param($Typ, $Name, $Result, $Message)
        $results.Add([pscustomobject]@{ Typ = $Typ; Name = $Name; Result = $Result; Message = $Message })
    }

    # ----- Objekte in Abhaengigkeitsreihenfolge -----------------------------
    foreach ($key in 'Host', 'Hostgruppe', 'Dienst', 'Dienstgruppe') {
        $t = $todo[$key]
        if ($t.Items.Count -eq 0) { continue }
        $items = @($t.Items | ForEach-Object {
                $xml = if ($key -in 'Host', 'Hostgruppe') { New-HostXml $_ } else { New-ServiceXml $_ }
                [pscustomobject]@{ Key = $_.Name; Xml = $xml }
            })
        $res = Set-XgsObject -Tag $t.Tag -Items $items -BatchSize $BatchSize
        foreach ($r in $res) {
            & $addResult $key $r.Key $(if ($r.Ok) { 'OK' } else { 'FEHLER' }) "[$($r.Code)] $($r.Message)"
            Write-XgsLog "$key $($r.Key): [$($r.Code)] $($r.Message)" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
        }
        $failed = @($res | Where-Object { -not $_.Ok }).Count
        if ($failed -gt 0) { throw "$failed $key-Objekt(e) konnten nicht angelegt werden. Abbruch, es wurden keine Regeln angelegt." }
    }

    # ----- Regeln: einzeln, verkettet ----------------------------------------
    $prev       = ''
    $ruleFailed = $false
    foreach ($r in $rules) {
        if ($fw.FirewallRule.ContainsKey($r.Name)) {
            & $addResult 'Regel' $r.Name 'SKIP' 'existiert bereits'
            Write-XgsLog "Regel $($r.Name): existiert bereits, uebersprungen" 'WARN'
            $prev = $r.Name
            continue
        }
        $pos, $anchor = Get-NextPosition $prev
        $res   = @(Set-XgsObject -Tag FirewallRule -Items @([pscustomobject]@{ Key = $r.Name; Xml = (New-RuleXml $r $pos $anchor) }) -BatchSize 1)[0]
        $where = if ($pos -eq 'After') { "nach '$anchor'" } else { $pos }
        & $addResult 'Regel' $r.Name $(if ($res.Ok) { 'OK' } else { 'FEHLER' }) "[$($res.Code)] $($res.Message)"
        Write-XgsLog "Regel $($r.Name) ($($r.Status), $where): [$($res.Code)] $($res.Message)" $(if ($res.Ok) { 'OK' } else { 'ERROR' })
        if (-not $res.Ok) {
            # Die Reihenfolge haengt an der Kette. Deshalb hier anhalten statt weitere Regeln falsch einzusortieren.
            $ruleFailed = $true
            Write-XgsLog 'Abbruch nach der ersten fehlgeschlagenen Regel. Ursache beheben und erneut starten, vorhandene Regeln werden uebersprungen.' 'ERROR'
            break
        }
        $prev = $r.Name
    }

    # ----- Regelgruppen --------------------------------------------------------
    if (-not $ruleFailed) {
        foreach ($g in ($rules | Where-Object { $_.Group } | Group-Object Group)) {
            $wanted = @($g.Group | ForEach-Object { $_.Name })
            if ($fw.FirewallRuleGroup.ContainsKey($g.Name)) {
                # Bestehende Gruppe: nur fehlende Regeln ergaenzen, nichts entfernen
                $node    = $fw.FirewallRuleGroup[$g.Name]
                $current = @($node.SelectNodes('SecurityPolicyList/SecurityPolicy') | ForEach-Object { $_.InnerText.Trim() })
                $merged  = Merge-RuleGroupList $current $wanted
                if ($merged.Count -eq $current.Count) {
                    & $addResult 'Regelgruppe' $g.Name 'SKIP' 'existiert bereits, vollstaendig'
                    Write-XgsLog "Regelgruppe '$($g.Name)' existiert bereits und enthaelt alle Regeln, uebersprungen" 'WARN'
                    continue
                }
                $item = [pscustomobject]@{ Key = $g.Name; Xml = (New-RuleGroupXml $g.Name $merged (Get-NodeText $node 'Description')) }
                $res  = @(Set-XgsObject -Tag FirewallRuleGroup -Items @($item) -Operation update -BatchSize 1)[0]
                $what = "um $($merged.Count - $current.Count) Regel(n) ergaenzt"
            }
            else {
                $item = [pscustomobject]@{ Key = $g.Name; Xml = (New-RuleGroupXml $g.Name $wanted) }
                $res  = @(Set-XgsObject -Tag FirewallRuleGroup -Items @($item) -BatchSize 1)[0]
                $what = 'angelegt'
            }
            & $addResult 'Regelgruppe' $g.Name $(if ($res.Ok) { 'OK' } else { 'FEHLER' }) "$what [$($res.Code)] $($res.Message)"
            Write-XgsLog "Regelgruppe $($g.Name): [$($res.Code)] $($res.Message)" $(if ($res.Ok) { 'OK' } else { 'ERROR' })
        }
    }

    # ----- Kontrolle: Regeln vorhanden, Reihenfolge laut Firewall -------------
    if ($rules.Count -gt 0) {
        $after   = @(Get-XgsObject -Tag FirewallRule | ForEach-Object { Get-NodeText $_ 'Name' } | Where-Object { $_ -ne '' })
        $want    = @($rules | ForEach-Object { $_.Name })
        $missing = @($want | Where-Object { $after -notcontains $_ })
        $seen    = @($after | Where-Object { $want -contains $_ })
        if ($missing.Count -gt 0) { Write-XgsLog "Kontrolle: Diese Regeln fehlen auf der Firewall: $($missing -join ', ')" 'ERROR' }
        elseif (($seen -join '|') -ne ($want -join '|')) {
            Write-XgsLog 'Kontrolle: Alle Regeln vorhanden, die API liefert sie aber in anderer Reihenfolge als die Eingabe. Reihenfolge in der GUI pruefen.' 'WARN'
        }
        else { Write-XgsLog "Kontrolle: Alle $($want.Count) Regeln vorhanden, Reihenfolge wie in der Eingabe" 'OK' }
    }

    # ----- Zusammenfassung ----------------------------------------------------
    $csvOut = Join-Path $LogDir "result-$Stamp.csv"
    $results | Export-Csv -Path $csvOut -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $results | Format-Table Typ, Name, Result, Message -AutoSize | Out-String -Width 250 | Write-Host

    $cntOk   = @($results | Where-Object Result -eq 'OK').Count
    $cntSkip = @($results | Where-Object Result -eq 'SKIP').Count
    $cntErr  = @($results | Where-Object Result -eq 'FEHLER').Count
    Write-XgsLog "Fertig: $cntOk angelegt, $cntSkip uebersprungen, $cntErr Fehler. Ergebnis: $csvOut" $(if ($cntErr) { 'WARN' } else { 'OK' })
    if ($cntErr -gt 0) {
        Write-XgsLog 'Details zu Fehlern auf der Firewall: /log/apiparser.log (Advanced Shell)' 'WARN'
        $script:ExitCode = 1
    }
}
finally {
    Disconnect-XgsFirewall
}
exit $script:ExitCode
