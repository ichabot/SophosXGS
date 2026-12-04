<#
.SYNOPSIS
    Legt Netzwerkobjekte (IP-Hosts), Dienste und Firewall-Regeln per XML-API auf
    einer Sophos Firewall (XGS / SFOS) an. Datenquelle sind drei CSV-Dateien.

.DESCRIPTION
    Ablauf:
      1. CSVs einlesen und pruefen (Pflichtfelder, IPs, Ports, Dubletten, Verweise)
      2. Login an der API testen
      3. Bestand lesen (Zonen, Hosts, Dienste, Regeln, Regelgruppen)
      4. Vorabpruefung: Jede Zone, jedes Netz und jeder Dienst, auf den eine Regel
         verweist, muss in den CSVs oder auf der Firewall vorhanden sein. Gleichnamige
         Hosts/Dienste mit abweichendem Inhalt fuehren zum Abbruch.
         Bis hierhin wird nichts geaendert.
      5. Hosts anlegen, Dienste anlegen, Regeln einzeln in CSV-Reihenfolge anlegen
      6. Optional alle Regeln in eine neue Regelgruppe legen (-RuleGroup)

    Vorhandene Objekte (gleicher Name, gleicher Inhalt) und vorhandene Regeln
    (gleicher Name) werden uebersprungen. Ein erneuter Lauf ist daher unkritisch.
    Das Skript aendert und loescht nie bestehende Objekte oder Regeln.

    Mit -DryRun wird keine Verbindung aufgebaut. Das Skript prueft nur die CSVs
    und schreibt die erzeugten Request-XMLs (ohne Zugangsdaten) nach .\output.

.PARAMETER Firewall
    Hostname oder IP der Firewall, optional mit Port (Standard 4444).

.PARAMETER HostCsv
    CSV mit Netzwerkobjekten. Standard: hosts.csv im Tool-Ordner. Darf fehlen.

.PARAMETER ServiceCsv
    CSV mit Diensten. Standard: services.csv im Tool-Ordner. Darf fehlen.

.PARAMETER RuleCsv
    CSV mit Firewall-Regeln. Standard: rules.csv im Tool-Ordner. Darf fehlen.

.PARAMETER Credential
    API-Benutzer. Ohne Angabe wird interaktiv abgefragt.

.PARAMETER DryRun
    Nur pruefen und XML erzeugen, nichts an die Firewall senden.

.PARAMETER Position
    Wohin die erste Regel kommt: Top (Standard) oder Bottom. Alle weiteren Regeln
    folgen direkt dahinter in CSV-Reihenfolge.

.PARAMETER AfterRule
    Name einer bestehenden Regel. Die neuen Regeln werden direkt dahinter eingefuegt.
    Hat Vorrang vor -Position.

.PARAMETER RuleGroup
    Name einer neuen Regelgruppe, in die alle Regeln der CSV gelegt werden.
    Existiert die Gruppe schon, bleibt sie unveraendert.

.PARAMETER AllDisabled
    Alle Regeln deaktiviert anlegen, egal was in der Spalte Status steht.
    Zum gefahrlosen Ausrollen: erst in der GUI pruefen, dann einschalten.

.PARAMETER BatchSize
    Anzahl Hosts bzw. Dienste pro API-Request. Standard: 20. Regeln gehen immer einzeln.

.PARAMETER SkipCertificateCheck
    Zertifikat der Firewall nicht pruefen (selbstsigniertes Admin-Zertifikat).

.PARAMETER DumpExisting
    Speichert vorhandene Regeln, Regelgruppen, Hosts, Dienste und Zonen als XML
    nach .\output und beendet sich danach.

.EXAMPLE
    .\Invoke-XgsRuleBulk.ps1 -DryRun

.EXAMPLE
    .\Invoke-XgsRuleBulk.ps1 -Firewall 192.168.1.1 -SkipCertificateCheck -RuleGroup 'Basis' -AllDisabled
#>
[CmdletBinding()]
param(
    [string]$Firewall,
    [string]$HostCsv    = (Join-Path $PSScriptRoot 'hosts.csv'),
    [string]$ServiceCsv = (Join-Path $PSScriptRoot 'services.csv'),
    [string]$RuleCsv    = (Join-Path $PSScriptRoot 'rules.csv'),
    [System.Management.Automation.PSCredential]$Credential,
    [switch]$DryRun,
    [ValidateSet('Top', 'Bottom')][string]$Position = 'Top',
    [string]$AfterRule,
    [string]$RuleGroup,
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

# ---------------------------------------------------------------------------
# Helfer
# ---------------------------------------------------------------------------

function Get-Field {
    # Feld einer CSV-Zeile als getrimmter Text, '' wenn Spalte fehlt oder leer ist
    param($Row, [string]$Name)
    if ($Row.PSObject.Properties.Name -contains $Name -and $null -ne $Row.$Name) { return ([string]$Row.$Name).Trim() }
    return ''
}

function Split-List {
    # "A, B|C" -> A, B, C. Leer oder "Any" bedeutet: keine Einschraenkung.
    param([string]$Value)
    $items = @($Value -split '[,|]' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($items.Count -eq 1 -and $items[0] -eq 'Any') { return , @() }
    return , $items
}

function ConvertTo-OnOff {
    # Enable/Disable aus freien Eingaben, $null bei unbekanntem Wert
    param([string]$Value, [string]$Default)
    if ($Value -eq '') { return $Default }
    if ($Value -match '^(enable|enabled|on|ja|yes|1|true|an)$') { return 'Enable' }
    if ($Value -match '^(disable|disabled|off|nein|no|0|false|aus)$') { return 'Disable' }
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

function Resolve-CsvPath {
    # Standardpfad darf fehlen (dann leer). Ein ausdruecklich angegebener Pfad muss existieren.
    param([string]$Path, [string]$ParamName)
    if (Test-Path $Path) { return $true }
    if ($script:Bound -contains $ParamName) { throw "CSV nicht gefunden: $Path" }
    return $false
}
$script:Bound = @($PSBoundParameters.Keys)

# ---------------------------------------------------------------------------
# CSVs einlesen und pruefen
# ---------------------------------------------------------------------------

function Import-HostCsv {
    param([string]$Path, [System.Collections.Generic.List[string]]$Errors)
    $out = New-Object System.Collections.Generic.List[object]
    if (-not (Resolve-CsvPath $Path 'HostCsv')) { return , $out.ToArray() }
    $line = 1
    foreach ($r in (Import-XgsCsv -Path $Path -RequiredColumns 'Name', 'Address')) {
        $line++
        $name = Get-Field $r 'Name'
        $type = Get-Field $r 'Type'
        $addr = Get-Field $r 'Address'
        $mask = Get-Field $r 'Netmask'
        if ($name -eq '' -or $addr -eq '') { $Errors.Add("hosts Zeile ${line}: Name oder Address ist leer"); continue }
        if ($name.Length -gt 60 -or $name.Contains(',')) { $Errors.Add("hosts Zeile ${line}: Name '$name' zu lang (max. 60) oder enthaelt ein Komma") }
        if ($type -eq '') { $type = if ($addr.Contains('-')) { 'Range' } elseif ($mask -ne '') { 'Network' } else { 'IP' } }

        $h = [pscustomobject]@{ Line = $line; Name = $name; Type = ''; Address = $addr; Netmask = ''; Start = ''; End = '' }
        switch -Regex ($type) {
            '^(IP|Host)$' {
                $h.Type = 'IP'
                if (-not (Test-XgsIPv4 $addr)) { $Errors.Add("hosts Zeile ${line}: Address '$addr' ungueltig") }
            }
            '^(Network|Netz|Net)$' {
                $h.Type = 'Network'
                $m = if ($mask -ne '') { ConvertTo-XgsNetmask $mask } else { $null }
                if (-not (Test-XgsIPv4 $addr)) { $Errors.Add("hosts Zeile ${line}: Address '$addr' ungueltig") }
                elseif (-not $m) { $Errors.Add("hosts Zeile ${line}: Netmask '$mask' fehlt oder ist ungueltig") }
                else {
                    $h.Netmask = $m
                    if (((Get-IPv4Number $addr) -band (Get-IPv4Number $m)) -ne (Get-IPv4Number $addr)) {
                        $Errors.Add("hosts Zeile ${line}: '$addr' ist keine Netzadresse zur Maske $m")
                    }
                }
            }
            '^(Range|IPRange)$' {
                $h.Type = 'Range'
                $parts = @($addr -split '-' | ForEach-Object { $_.Trim() })
                if ($parts.Count -ne 2 -or -not (Test-XgsIPv4 $parts[0]) -or -not (Test-XgsIPv4 $parts[1])) {
                    $Errors.Add("hosts Zeile ${line}: Bereich '$addr' ungueltig (Format 10.0.0.10-10.0.0.20)")
                }
                else { $h.Start = $parts[0]; $h.End = $parts[1] }
            }
            default { $Errors.Add("hosts Zeile ${line}: Type '$type' ungueltig (IP, Network oder Range)") }
        }
        $out.Add($h)
    }
    $out | Group-Object Name | Where-Object Count -gt 1 | ForEach-Object {
        $Errors.Add("hosts: Name '$($_.Name)' mehrfach (Zeilen $(($_.Group.Line) -join ', '))")
    }
    return , $out.ToArray()
}

function Import-ServiceCsv {
    # Mehrere Zeilen mit gleichem Namen ergeben EIN Dienstobjekt mit mehreren Eintraegen
    param([string]$Path, [System.Collections.Generic.List[string]]$Errors)
    $out = New-Object System.Collections.Generic.List[object]
    if (-not (Resolve-CsvPath $Path 'ServiceCsv')) { return , $out.ToArray() }
    $byName = [ordered]@{}
    $line = 1
    foreach ($r in (Import-XgsCsv -Path $Path -RequiredColumns 'Name', 'Protocol', 'Ports')) {
        $line++
        $name  = Get-Field $r 'Name'
        $proto = (Get-Field $r 'Protocol').ToUpper()
        $ports = Get-Field $r 'Ports'
        if ($name -eq '' -or $proto -eq '' -or $ports -eq '') { $Errors.Add("services Zeile ${line}: Name, Protocol oder Ports ist leer"); continue }
        if ($name.Length -gt 60 -or $name.Contains(',')) { $Errors.Add("services Zeile ${line}: Name '$name' zu lang (max. 60) oder enthaelt ein Komma") }
        if ($proto -notin 'TCP', 'UDP') { $Errors.Add("services Zeile ${line}: Protocol '$proto' ungueltig (TCP oder UDP)"); continue }
        if (-not $byName.Contains($name)) { $byName[$name] = New-Object System.Collections.Generic.List[string] }
        foreach ($p in ($ports -split '[,|]' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })) {
            if ($p -notmatch '^(\d{1,5})(?:\s*[:\-]\s*(\d{1,5}))?$') { $Errors.Add("services Zeile ${line}: Port '$p' ungueltig (445 oder 49152:65535)"); continue }
            $a = [int]$Matches[1]
            $b = if ($Matches[2]) { [int]$Matches[2] } else { $a }
            if ($a -lt 1 -or $b -gt 65535 -or $a -gt $b) { $Errors.Add("services Zeile ${line}: Port '$p' ausserhalb 1-65535"); continue }
            $entry = if ($a -eq $b) { "$proto/$a" } else { "$proto/${a}:$b" }
            if (-not $byName[$name].Contains($entry)) { $byName[$name].Add($entry) }
        }
    }
    foreach ($k in $byName.Keys) { $out.Add([pscustomobject]@{ Name = $k; Entries = @($byName[$k]) }) }
    return , $out.ToArray()
}

function Import-RuleCsv {
    param([string]$Path, [System.Collections.Generic.List[string]]$Errors)
    $out = New-Object System.Collections.Generic.List[object]
    if (-not (Resolve-CsvPath $Path 'RuleCsv')) { return , $out.ToArray() }
    $line = 1
    foreach ($r in (Import-XgsCsv -Path $Path -RequiredColumns 'Name', 'Action')) {
        $line++
        $name = Get-Field $r 'Name'
        if ($name -eq '') { $Errors.Add("rules Zeile ${line}: Name ist leer"); continue }
        if ($name.Length -gt 60 -or $name.Contains(',')) { $Errors.Add("rules Zeile ${line}: Name '$name' zu lang (max. 60) oder enthaelt ein Komma") }

        $action = switch -Regex (Get-Field $r 'Action') {
            '^(accept|allow|erlauben)$' { 'Accept'; break }
            '^(drop|verwerfen)$'        { 'Drop'; break }
            '^(reject|ablehnen)$'       { 'Reject'; break }
            default                     { $null }
        }
        if (-not $action) { $Errors.Add("rules Zeile ${line}: Action '$(Get-Field $r 'Action')' ungueltig (Accept, Drop oder Reject)") }

        $log    = ConvertTo-OnOff (Get-Field $r 'Log') 'Enable'
        $status = ConvertTo-OnOff (Get-Field $r 'Status') 'Enable'
        if (-not $log)    { $Errors.Add("rules Zeile ${line}: Log '$(Get-Field $r 'Log')' ungueltig (Enable oder Disable)") }
        if (-not $status) { $Errors.Add("rules Zeile ${line}: Status '$(Get-Field $r 'Status')' ungueltig (Enable oder Disable)") }
        if ($AllDisabled) { $status = 'Disable' }

        $out.Add([pscustomobject]@{
            Line        = $line
            Name        = $name
            Action      = $action
            SrcZones    = (Split-List (Get-Field $r 'SourceZones'))
            SrcNets     = (Split-List (Get-Field $r 'SourceNetworks'))
            DstZones    = (Split-List (Get-Field $r 'DestinationZones'))
            DstNets     = (Split-List (Get-Field $r 'DestinationNetworks'))
            Services    = (Split-List (Get-Field $r 'Services'))
            Log         = $log
            Status      = $status
            WebFilter   = (Get-Field $r 'WebFilter')
            IPS         = (Get-Field $r 'IPS')
            Description = (Get-Field $r 'Description')
        })
    }
    $out | Group-Object Name | Where-Object Count -gt 1 | ForEach-Object {
        $Errors.Add("rules: Name '$($_.Name)' mehrfach (Zeilen $(($_.Group.Line) -join ', '))")
    }
    return , $out.ToArray()
}

# ---------------------------------------------------------------------------
# XML-Bausteine
# ---------------------------------------------------------------------------

function New-HostXml {
    param($h)
    $n = ConvertTo-XgsXmlText $h.Name
    $body = switch ($h.Type) {
        'IP'      { "      <HostType>IP</HostType>`n      <IPAddress>$($h.Address)</IPAddress>" }
        'Network' { "      <HostType>Network</HostType>`n      <IPAddress>$($h.Address)</IPAddress>`n      <Subnet>$($h.Netmask)</Subnet>" }
        'Range'   { "      <HostType>IPRange</HostType>`n      <StartIPAddress>$($h.Start)</StartIPAddress>`n      <EndIPAddress>$($h.End)</EndIPAddress>" }
    }
@"
    <IPHost transactionid="$n">
      <Name>$n</Name>
      <IPFamily>IPv4</IPFamily>
$body
    </IPHost>
"@
}

function New-ServiceXml {
    param($s)
    $n = ConvertTo-XgsXmlText $s.Name
    $details = ($s.Entries | ForEach-Object {
            $proto, $port = $_ -split '/', 2
            "        <ServiceDetail>`n          <SourcePort>1:65535</SourcePort>`n          <DestinationPort>$port</DestinationPort>`n          <Protocol>$proto</Protocol>`n        </ServiceDetail>"
        }) -join "`n"
@"
    <Services transactionid="$n">
      <Name>$n</Name>
      <Type>TCPorUDP</Type>
      <ServiceDetails>
$details
      </ServiceDetails>
    </Services>
"@
}

function New-ListXml {
    # <Outer><Inner>a</Inner><Inner>b</Inner></Outer>, leer wenn keine Werte (= Any)
    param([string]$Outer, [string]$Inner, [string[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $items = ($Values | ForEach-Object { "        <$Inner>$(ConvertTo-XgsXmlText $_)</$Inner>" }) -join "`n"
    return "      <$Outer>`n$items`n      </$Outer>"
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
    if ($Pos -eq 'After') { $head.Add("      <After>`n        <Name>$(ConvertTo-XgsXmlText $Anchor)</Name>`n      </After>") }
    $head.Add('      <PolicyType>Network</PolicyType>')
    $head.Add('      <NetworkPolicy>')

    $np = New-Object System.Collections.Generic.List[string]
    $np.Add("      <Action>$($r.Action)</Action>")
    $np.Add("      <LogTraffic>$($r.Log)</LogTraffic>")
    foreach ($x in @(
            (New-ListXml 'SourceZones' 'Zone' $r.SrcZones),
            (New-ListXml 'SourceNetworks' 'Network' $r.SrcNets),
            (New-ListXml 'Services' 'Service' $r.Services))) { if ($x) { $np.Add($x) } }
    $np.Add('      <Schedule>All The Time</Schedule>')
    foreach ($x in @(
            (New-ListXml 'DestinationZones' 'Zone' $r.DstZones),
            (New-ListXml 'DestinationNetworks' 'Network' $r.DstNets))) { if ($x) { $np.Add($x) } }
    if ($r.WebFilter -ne '') { $np.Add("      <WebFilter>$(ConvertTo-XgsXmlText $r.WebFilter)</WebFilter>") }
    if ($r.IPS -ne '')       { $np.Add("      <IntrusionPrevention>$(ConvertTo-XgsXmlText $r.IPS)</IntrusionPrevention>") }

    $inner = ($np | ForEach-Object { ($_ -split "`n" | ForEach-Object { "  $_" }) -join "`n" }) -join "`n"
    return (($head -join "`n") + "`n" + $inner + "`n      </NetworkPolicy>`n    </FirewallRule>")
}

function New-RuleGroupXml {
    param([string]$Name, [string[]]$Rules)
    $n = ConvertTo-XgsXmlText $Name
    $items = ($Rules | ForEach-Object { "        <SecurityPolicy>$(ConvertTo-XgsXmlText $_)</SecurityPolicy>" }) -join "`n"
@"
    <FirewallRuleGroup transactionid="$n">
      <Name>$n</Name>
      <Description>Angelegt per Invoke-XgsRuleBulk</Description>
      <SecurityPolicyList>
$items
      </SecurityPolicyList>
      <Policytype>Any</Policytype>
    </FirewallRuleGroup>
"@
}

function Get-FirstPosition {
    # Position und Anker fuer eine Regel, abhaengig von der zuvor verarbeiteten Regel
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
    $t = Get-NodeText $Node 'HostType'
    switch ($h.Type) {
        'IP'      { return ($t -eq 'IP' -and (Get-NodeText $Node 'IPAddress') -eq $h.Address) }
        'Network' { return ($t -eq 'Network' -and (Get-NodeText $Node 'IPAddress') -eq $h.Address -and (Get-NodeText $Node 'Subnet') -eq $h.Netmask) }
        'Range'   { return ($t -eq 'IPRange' -and (Get-NodeText $Node 'StartIPAddress') -eq $h.Start -and (Get-NodeText $Node 'EndIPAddress') -eq $h.End) }
    }
    return $false
}

function Test-ServiceMatches {
    param($Node, $s)
    $have = @($Node.SelectNodes('ServiceDetails/ServiceDetail') | ForEach-Object {
            "$((Get-NodeText $_ 'Protocol').ToUpper())/$(Get-NodeText $_ 'DestinationPort')"
        } | Sort-Object -Unique)
    $want = @($s.Entries | Sort-Object -Unique)
    return (($have -join ' ') -eq ($want -join ' '))
}

function Get-XgsNamedNodes {
    # Liefert Hashtable Name -> Knoten. "No. of records Zero." ergibt eine leere Tabelle.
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
    $errors   = New-Object System.Collections.Generic.List[string]
    $hosts    = Import-HostCsv -Path $HostCsv -Errors $errors
    $services = Import-ServiceCsv -Path $ServiceCsv -Errors $errors
    $rules    = Import-RuleCsv -Path $RuleCsv -Errors $errors
    if ($errors.Count -gt 0) {
        $errors | ForEach-Object { Write-XgsLog $_ 'ERROR' }
        throw "Die CSVs enthalten $($errors.Count) Fehler. Abbruch."
    }
    if ($hosts.Count + $services.Count + $rules.Count -eq 0) { Write-XgsLog 'Keine der CSVs enthaelt Eintraege.' 'WARN'; return }
    Write-XgsLog "CSVs geprueft: $($hosts.Count) Host(s), $($services.Count) Dienst(e), $($rules.Count) Regel(n)" 'OK'
    if ($AllDisabled -and $rules.Count -gt 0) { Write-XgsLog 'Alle Regeln werden DEAKTIVIERT angelegt (-AllDisabled).' 'WARN' }

    $csvHostNames = @($hosts | ForEach-Object { $_.Name })
    $csvSvcNames  = @($services | ForEach-Object { $_.Name })
    $refZones = @($rules | ForEach-Object { $_.SrcZones + $_.DstZones } | Sort-Object -Unique)
    $refNets  = @($rules | ForEach-Object { $_.SrcNets + $_.DstNets } | Sort-Object -Unique)
    $refSvcs  = @($rules | ForEach-Object { $_.Services } | Sort-Object -Unique)
}

if ($DryRun) {
    if ($hosts.Count -gt 0) {
        Set-Content -Path (Join-Path $OutDir "dryrun-$Stamp-1-hosts.xml") -Encoding UTF8 `
            -Value (New-XgsRequestXml -NoLogin -Body "  <Set operation=`"add`">`n$(($hosts | ForEach-Object { New-HostXml $_ }) -join "`n")`n  </Set>")
        $hosts | Format-Table Name, Type, Address, Netmask -AutoSize | Out-String -Width 250 | Write-Host
    }
    if ($services.Count -gt 0) {
        Set-Content -Path (Join-Path $OutDir "dryrun-$Stamp-2-services.xml") -Encoding UTF8 `
            -Value (New-XgsRequestXml -NoLogin -Body "  <Set operation=`"add`">`n$(($services | ForEach-Object { New-ServiceXml $_ }) -join "`n")`n  </Set>")
        $services | Select-Object Name, @{ n = 'Eintraege'; e = { $_.Entries -join ', ' } } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
    }
    if ($rules.Count -gt 0) {
        $prev = ''
        $xml  = foreach ($r in $rules) { $pos, $anchor = Get-FirstPosition $prev; New-RuleXml $r $pos $anchor; $prev = $r.Name }
        Set-Content -Path (Join-Path $OutDir "dryrun-$Stamp-3-rules.xml") -Encoding UTF8 `
            -Value (New-XgsRequestXml -NoLogin -Body "  <Set operation=`"add`">`n$($xml -join "`n")`n  </Set>")
        if ($RuleGroup) {
            Set-Content -Path (Join-Path $OutDir "dryrun-$Stamp-4-rulegroup.xml") -Encoding UTF8 `
                -Value (New-XgsRequestXml -NoLogin -Body "  <Set operation=`"add`">`n$(New-RuleGroupXml $RuleGroup @($rules | ForEach-Object { $_.Name }))`n  </Set>")
        }
        $i = 0
        $rules | ForEach-Object {
            $i++
            [pscustomobject]@{
                Nr = $i; Name = $_.Name; Aktion = $_.Action; Status = $_.Status
                Quelle = ((@($_.SrcZones) + @($_.SrcNets)) -join ', ')
                Ziel   = ((@($_.DstZones) + @($_.DstNets)) -join ', ')
                Dienste = $(if ($_.Services.Count) { $_.Services -join ', ' } else { 'Any' })
            }
        } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
    }
    $extNets = @($refNets | Where-Object { $csvHostNames -notcontains $_ })
    $extSvcs = @($refSvcs | Where-Object { $csvSvcNames -notcontains $_ })
    if ($refZones.Count) { Write-XgsLog "Diese Zonen muessen auf der Firewall existieren: $($refZones -join ', ')" }
    if ($extNets.Count)  { Write-XgsLog "Diese Netze stehen nicht in der Host-CSV und muessen auf der Firewall existieren: $($extNets -join ', ')" 'WARN' }
    if ($extSvcs.Count)  { Write-XgsLog "Diese Dienste stehen nicht in der Dienst-CSV und muessen auf der Firewall existieren: $($extSvcs -join ', ')" 'WARN' }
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
    Write-XgsLog 'Lese Bestand (Zonen, Hosts, Dienste, Regeln)'
    $fwZones   = Get-XgsNamedNodes 'Zone'
    $fwHosts   = Get-XgsNamedNodes 'IPHost'
    $fwNetObjs = @($fwHosts.Keys)
    foreach ($tag in 'IPHostGroup', 'FQDNHost', 'FQDNHostGroup') { $fwNetObjs += @((Get-XgsNamedNodes $tag).Keys) }
    $fwSvcs    = Get-XgsNamedNodes 'Services'
    $fwSvcObjs = @($fwSvcs.Keys) + @((Get-XgsNamedNodes 'ServiceGroup').Keys)
    $fwRules   = Get-XgsNamedNodes 'FirewallRule'
    $fwGroups  = Get-XgsNamedNodes 'FirewallRuleGroup'

    # ----- Vorabpruefung (aendert nichts) -----------------------------------
    $problems = New-Object System.Collections.Generic.List[string]
    $refZones | Where-Object { @($fwZones.Keys) -notcontains $_ } | ForEach-Object { $problems.Add("Zone '$_' existiert nicht auf der Firewall") }
    $refNets  | Where-Object { $csvHostNames -notcontains $_ -and $fwNetObjs -notcontains $_ } | ForEach-Object { $problems.Add("Netz '$_' steht weder in der Host-CSV noch auf der Firewall") }
    $refSvcs  | Where-Object { $csvSvcNames -notcontains $_ -and $fwSvcObjs -notcontains $_ } | ForEach-Object { $problems.Add("Dienst '$_' steht weder in der Dienst-CSV noch auf der Firewall") }
    if ($AfterRule -and -not $fwRules.ContainsKey($AfterRule)) { $problems.Add("-AfterRule: Regel '$AfterRule' existiert nicht auf der Firewall") }

    $hostTodo = New-Object System.Collections.Generic.List[object]
    foreach ($h in $hosts) {
        if (-not $fwHosts.ContainsKey($h.Name)) { $hostTodo.Add($h); continue }
        if (Test-HostMatches $fwHosts[$h.Name] $h) { Write-XgsLog "Host $($h.Name): existiert bereits mit gleichem Inhalt, uebersprungen" 'WARN' }
        else { $problems.Add("Host '$($h.Name)' existiert bereits mit ANDEREM Inhalt") }
    }
    $svcTodo = New-Object System.Collections.Generic.List[object]
    foreach ($s in $services) {
        if (-not $fwSvcs.ContainsKey($s.Name)) { $svcTodo.Add($s); continue }
        if (Test-ServiceMatches $fwSvcs[$s.Name] $s) { Write-XgsLog "Dienst $($s.Name): existiert bereits mit gleichem Inhalt, uebersprungen" 'WARN' }
        else { $problems.Add("Dienst '$($s.Name)' existiert bereits mit ANDEREM Inhalt") }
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

    # ----- Hosts und Dienste -------------------------------------------------
    foreach ($job in @(
            @{ Typ = 'Host'; Tag = 'IPHost'; Todo = $hostTodo; Xml = { param($o) New-HostXml $o } },
            @{ Typ = 'Dienst'; Tag = 'Services'; Todo = $svcTodo; Xml = { param($o) New-ServiceXml $o } })) {
        if ($job.Todo.Count -eq 0) { continue }
        $items = @($job.Todo | ForEach-Object { [pscustomobject]@{ Key = $_.Name; Xml = (& $job.Xml $_) } })
        $res   = Set-XgsObject -Tag $job.Tag -Items $items -BatchSize $BatchSize
        foreach ($r in $res) {
            & $addResult $job.Typ $r.Key $(if ($r.Ok) { 'OK' } else { 'FEHLER' }) "[$($r.Code)] $($r.Message)"
            Write-XgsLog "$($job.Typ) $($r.Key): [$($r.Code)] $($r.Message)" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
        }
        $failed = @($res | Where-Object { -not $_.Ok }).Count
        if ($failed -gt 0) { throw "$failed $($job.Typ)-Objekt(e) konnten nicht angelegt werden. Abbruch, es wurden keine Regeln angelegt." }
    }

    # ----- Regeln: einzeln, in CSV-Reihenfolge -------------------------------
    $prev       = ''
    $ruleFailed = $false
    foreach ($r in $rules) {
        if ($fwRules.ContainsKey($r.Name)) {
            & $addResult 'Regel' $r.Name 'SKIP' 'existiert bereits'
            Write-XgsLog "Regel $($r.Name): existiert bereits, uebersprungen" 'WARN'
            $prev = $r.Name
            continue
        }
        $pos, $anchor = Get-FirstPosition $prev
        $item = [pscustomobject]@{ Key = $r.Name; Xml = (New-RuleXml $r $pos $anchor) }
        $res  = @(Set-XgsObject -Tag FirewallRule -Items @($item) -BatchSize 1)[0]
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

    # ----- Regelgruppe --------------------------------------------------------
    if ($RuleGroup -and $rules.Count -gt 0 -and -not $ruleFailed) {
        if ($fwGroups.ContainsKey($RuleGroup)) {
            & $addResult 'Gruppe' $RuleGroup 'SKIP' 'existiert bereits, unveraendert'
            Write-XgsLog "Regelgruppe '$RuleGroup' existiert bereits und bleibt unveraendert. Neue Regeln bei Bedarf in der GUI hineinziehen." 'WARN'
        }
        else {
            $item = [pscustomobject]@{ Key = $RuleGroup; Xml = (New-RuleGroupXml $RuleGroup @($rules | ForEach-Object { $_.Name })) }
            $res  = @(Set-XgsObject -Tag FirewallRuleGroup -Items @($item) -BatchSize 1)[0]
            & $addResult 'Gruppe' $RuleGroup $(if ($res.Ok) { 'OK' } else { 'FEHLER' }) "[$($res.Code)] $($res.Message)"
            Write-XgsLog "Regelgruppe ${RuleGroup}: [$($res.Code)] $($res.Message)" $(if ($res.Ok) { 'OK' } else { 'ERROR' })
            if (-not $res.Ok) { Write-XgsLog 'Die Regeln sind angelegt, nur die Gruppe fehlt. Gruppe in der GUI anlegen und Regeln hineinziehen.' 'WARN' }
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
            Write-XgsLog 'Kontrolle: Alle Regeln vorhanden, die API liefert sie aber in anderer Reihenfolge als die CSV. Reihenfolge in der GUI pruefen.' 'WARN'
        }
        else { Write-XgsLog "Kontrolle: Alle $($want.Count) Regeln vorhanden, Reihenfolge wie in der CSV" 'OK' }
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
