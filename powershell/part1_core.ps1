#Requires -Version 5.1
<#
.SYNOPSIS
    PieVa for PowerShell - agentless network Vulnerability Assessment for Windows jump boxes.
    No installation, no admin rights: uses only built-in PowerShell / .NET (and curl.exe / nslookup when present).
    Also runs on Kali/Linux with PowerShell 7 (pwsh). Output is compatible with the Kali edition of PieVa.

.EXAMPLE
    .\pieva.ps1 -Target 10.10.10.0/24
.EXAMPLE
    .\pieva.ps1 -TargetFile .\scope.txt -Engagement ENG-2026-001 -Project "ACME Corp" -Window 22:00-06:00
.EXAMPLE
    .\pieva.ps1 -Target 10.0.0.5,10.0.0.6 -Ports 1-1024 -Fast
.EXAMPLE
    .\pieva.ps1 -TargetFile .\scope.txt -Ports checks      # only the ports PieVa's checks test (fastest)
.NOTES
    Author : Root200X  (https://github.com/Root200X/pieva)
    For authorised security testing only.
    If script execution is blocked:  powershell -ExecutionPolicy Bypass -File .\pieva.ps1 -Target ...
#>
[CmdletBinding()]
param(
    [string[]]$Target,
    [string]$TargetFile,
    [string]$Ports = 'all',
    [string]$Checks = 'all',
    [switch]$Fast,
    [string]$Engagement = '',
    [string]$Project = '',
    [string]$Window = '',
    [string]$OutDir = '.\pieva_results',
    [int]$Timeout = 3000,
    [int]$Workers = 0,
    [switch]$NoPng,
    [switch]$NoSafePng,
    [switch]$NoUdp,
    [string]$ClockFormat = 'HH:mm',
    [string]$Prompt = '',
    [string]$Wordlist = '',
    [ValidateSet('', 'powershell', 'kali')][string]$Style = '',
    [ValidateSet('ask', 'powershell', 'kali')][string]$Mode = 'ask',
    [switch]$NoPing,
    [switch]$PingOnly,
    [switch]$ListChecks,
    [string]$InternalDirsearch = '',
    [string]$InternalOut = '',
    [string]$InternalLog = ''
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'Continue'
$PieVaVersion = '1.9.0'
$PieVaAuthor  = 'Root200X'
# ports PieVa's checks test (-Ports checks = fastest coverage); generated from the Kali edition's check registry
$Script:CheckPorts = @(21, 22, 23, 25, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 512, 513, 514, 587, 636, 853, 873, 989, 990, 992, 993, 994, 995, 1433, 1521, 1526, 2049, 2222, 2323, 2375, 2376, 2379, 2525, 3000, 3268, 3269, 3306, 3389, 4443, 5000, 5061, 5432, 5800, 5900, 5901, 5902, 5984, 5985, 5986, 6000, 6001, 6379, 6443, 6984, 7001, 7443, 8000, 8008, 8080, 8081, 8088, 8443, 8834, 8888, 9000, 9090, 9200, 9443, 10250, 10255, 10443, 11211, 27017, 27018, 47001)
$Script:OnWindows = ($env:OS -eq 'Windows_NT')
$Script:RxOpt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Multiline'
$Script:Latin1 = [Text.Encoding]::GetEncoding(28591)

#@@CATALOG@@

$Script:CheckList = [ordered]@{
    'tls'           = 'TLS/SSL: deprecated protocols, certificate expired/expiring/self-signed/untrusted, weak key, hostname'
    'http'          = 'HTTP: version disclosure, headers, HSTS, clickjacking, cookies, Host header injection, TRACE, methods'
    'cors'          = 'CORS: arbitrary origin / null origin reflection'
    'dirsearch'     = 'Directory / file discovery (dirsearch-style) + directory listing on found folders'
    'smb'           = 'SMB: SMBv1 enabled, message signing not required'
    'rdp'           = 'RDP: Network Level Authentication (NLA) not enforced'
    'ssh'           = 'SSH: weak algorithms, Terrapin (CVE-2023-48795), version disclosure'
    'ftp'           = 'FTP: anonymous login, cleartext (no AUTH TLS), banner'
    'smtp'          = 'SMTP: STARTTLS missing, AUTH before TLS, VRFY, banner'
    'cleartext'     = 'Telnet / POP3 / IMAP cleartext services'
    'ldap'          = 'LDAP: anonymous bind read access, LDAP signing not required'
    'dns'           = 'DNS: open recursion, version.bind disclosure (UDP 53)'
    'snmp'          = 'SNMP: default / weak community strings (UDP 161)'
    'mssql'         = 'MSSQL: version / instance disclosure (SQL Browser), end-of-life version'
    'mysql'         = 'MySQL/MariaDB version disclosure'
    'redis'         = 'Redis unauthenticated access'
    'memcached'     = 'Memcached unauthenticated access'
    'elasticsearch' = 'Elasticsearch unauthenticated access'
    'couchdb'       = 'CouchDB unauthenticated database listing'
    'containers'    = 'Docker API, Kubernetes API, kubelet exposure'
    'vnc'           = 'VNC without authentication'
    'winrm'         = 'WinRM over HTTP, Basic authentication'
    'version'       = 'Service version disclosure on any other open port'
}

if ($ListChecks) {
    $Script:CheckList.GetEnumerator() | ForEach-Object { '{0,-14} {1}' -f $_.Key, $_.Value }
    return
}

# ------------------------------------------------------------------------------------------------ utilities
function Get-PvNow { (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz') }

function Test-Rx([string]$Text, [string]$Pattern) {
    if (-not $Text -or -not $Pattern) { return $false }
    return [regex]::IsMatch($Text, $Pattern, $Script:RxOpt)
}
function Get-Rx([string]$Text, [string]$Pattern) {
    if (-not $Text) { return $null }
    $m = [regex]::Match($Text, $Pattern, $Script:RxOpt)
    if ($m.Success) { return $m } else { return $null }
}
function Get-RxAll([string]$Text, [string]$Pattern) {
    if (-not $Text) { return @() }
    return @([regex]::Matches($Text, $Pattern, $Script:RxOpt))
}

function ConvertTo-PvCsvField([string]$s) {
    if ($null -eq $s) { $s = '' }
    if ($s -match '[",\r\n]') { return '"' + ($s -replace '"', '""') + '"' }
    return $s
}
function Write-PvCsvRow([string]$Path, [object[]]$Fields) {
    $line = ($Fields | ForEach-Object { ConvertTo-PvCsvField ([string]$_) }) -join ','
    for ($try = 0; $try -lt 20; $try++) {   # background jobs append to the same log
        try { [IO.File]::AppendAllText($Path, $line + "`r`n", [Text.Encoding]::UTF8); return } catch { Start-Sleep -Milliseconds 50 }
    }
}

function ConvertTo-PvHashtable($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [datetime]) { return $o.ToString('yyyy-MM-ddTHH:mm:sszzz') }          # PS7 ConvertFrom-Json turns ISO strings into dates
    if ($o -is [datetimeoffset]) { return $o.ToString('yyyy-MM-ddTHH:mm:sszzz') }
    if ($o -is [Management.Automation.PSCustomObject]) {
        $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-PvHashtable $p.Value }; return $h
    }
    if ($o -is [Collections.IEnumerable] -and $o -isnot [string]) {
        $l = New-Object Collections.ArrayList; foreach ($x in $o) { [void]$l.Add((ConvertTo-PvHashtable $x)) }; return ,$l
    }
    return $o
}

function Get-PvSafeName([string]$s, [int]$n = 80) {
    $x = ($s -replace '[^A-Za-z0-9._-]+', '_').Trim('_')
    if ($x.Length -gt $n) { $x = $x.Substring(0, $n) }
    return $x
}

$Script:LogLock = New-Object Object
function Write-PvLog($Started, $Finished, $Ip, $Port, $Proto, $Check, $Cmd) {
    if (-not $Script:ActivityLog) { return }
    $src = ''
    if ($Script:SourceIps.ContainsKey([string]$Ip)) { $src = $Script:SourceIps[[string]$Ip] }
    Write-PvCsvRow $Script:ActivityLog @($Started, $Finished, $src, $Ip, $Port, $Proto, $Check, $Cmd, 0)
}

# ------------------------------------------------------------------------------------------------ result model
function New-PvList { return ,(New-Object System.Collections.ArrayList) }

function New-PvResult([string]$Check, $Svc) {
    return [ordered]@{
        check = $Check; host = $Svc.host; port = [int]$Svc.port; proto = $Svc.proto; hostname = $Svc.hostname
        status = 'SAFE'; issues = (New-PvList); notes = (New-PvList); steps = (New-PvList); marks = (New-PvList)
        details = @{}; error = ''; evidence_png = ''; evidence_txt = ''; issue_pngs = @{}; tests = (New-PvList)
        safe_pngs = @{}
    }
}

function Add-PvStep($R, [string]$Cmd, [string]$Output, [string]$Started = '') {
    if (-not $Started) { $Started = Get-PvNow }
    $out = ([string]$Output -replace "`r", '').TrimEnd()
    $st = [ordered]@{ cmd = $Cmd; output = $out; rc = 0; started = $Started; ts = (Get-PvNow); ansi = '' }
    [void]$R.steps.Add($st)
    Write-PvLog $Started $st.ts ($(if ($R.hostname) { $R.hostname } else { $R.host })) $R.port $R.proto $R.check $Cmd
    return $out
}

function Add-PvIssue($R, [string]$Key, [string[]]$Marks = @(), [string]$Detail = '') {
    $iss = $Catalog[$Key]
    if (-not $iss) { throw "Unknown issue key $Key" }
    if (-not (@($R.issues) | Where-Object { $_.key -eq $Key })) { [void]$R.issues.Add($iss) }
    if ($Detail) {
        if (-not $R.details.ContainsKey($Key)) { $R.details[$Key] = (New-PvList) }
        [void]$R.details[$Key].Add($Detail)
    }
    $step = $R.steps.Count - 1
    $kind = 'red'; if ($iss.manual) { $kind = 'yellow' }
    foreach ($m in $Marks) { if ($m) { [void]$R.marks.Add(@($step, $m, $Key, $kind)) } }
    if (-not (@($R.tests) | Where-Object { $_.issue.key -eq $Key })) {
        [void]$R.tests.Add([ordered]@{ issue = $iss; step = $step; safe = (New-PvList) })
    }
}

function Add-PvTested($R, [string]$Key, [string[]]$Safe = @()) {
    $iss = $Catalog[$Key]
    $t = @($R.tests) | Where-Object { $_.issue.key -eq $Key } | Select-Object -First 1
    if ($t) { foreach ($s in $Safe) { if ($s) { [void]$t.safe.Add($s) } }; return }
    $list = New-PvList
    foreach ($s in $Safe) { if ($s) { [void]$list.Add($s) } }
    [void]$R.tests.Add([ordered]@{ issue = $iss; step = ($R.steps.Count - 1); safe = $list })
}

function Complete-PvResult($R) {
    if ($R.status -eq 'N/A') { return }
    if (@($R.issues) | Where-Object { -not $_.manual }) { $R.status = 'VULNERABLE' }
    elseif ($R.issues.Count -gt 0) { $R.status = 'MANUAL_VERIFICATION' }
    elseif ($R.error) { $R.status = 'ERROR' }
    else { $R.status = 'SAFE' }
}

function Get-PvLabel($R) {
    $n = $R.host; if ($R.hostname) { $n = $R.hostname }
    if ($R.port) { return "${n}:$($R.port)" } else { return $n }
}

function Get-PvTestStatus($R, [string]$Key) {
    foreach ($i in $R.issues) { if ($i.key -eq $Key) { if ($i.manual) { return 'Manual Verification' } else { return 'Vulnerable' } } }
    return 'Not Vulnerable'
}

# ------------------------------------------------------------------------------------------------ targets
function ConvertFrom-PvTargets([string[]]$Items) {
    $out = [ordered]@{}
    foreach ($raw in $Items) {
        foreach ($tok in ($raw -split '[,\s]+')) {
            if (-not $tok -or $tok.StartsWith('#')) { continue }
            $hostname = ''; $extra = $null
            $t = $tok -replace '^[a-z][a-z0-9+.-]*://', ''
            $t = ($t -split '/')[0]
            if ($tok -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
                $base = [Net.IPAddress]::Parse($Matches[1]).GetAddressBytes(); [Array]::Reverse($base)
                $baseInt = [BitConverter]::ToUInt32($base, 0); $bits = [int]$Matches[2]
                if ($bits -lt 16) { Write-Warning "Skipping $tok (larger than /16)"; continue }
                $size = [math]::Pow(2, 32 - $bits); $net = $baseInt - ($baseInt % $size)
                $first = 1; $last = $size - 2; if ($size -le 2) { $first = 0; $last = $size - 1 }
                for ($i = $first; $i -le $last; $i++) {
                    $b = [BitConverter]::GetBytes([uint32]($net + $i)); [Array]::Reverse($b)
                    $ip = ([Net.IPAddress]::new($b)).ToString(); $out["$ip|"] = [ordered]@{ ip = $ip; hostname = ''; extra = @() }
                }
                continue
            }
            if ($tok -match '^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$') {
                for ($i = [int]$Matches[2]; $i -le [int]$Matches[3]; $i++) {
                    $ip = "$($Matches[1])$i"; $out["$ip|"] = [ordered]@{ ip = $ip; hostname = ''; extra = @() }
                }
                continue
            }
            if ($t -match '^(.+):(\d+)$') { $t = $Matches[1]; $extra = [int]$Matches[2] }
            elseif ($tok -match '^https://') { $extra = 443 } elseif ($tok -match '^http://') { $extra = 80 }
            $ipObj = $null
            if ([Net.IPAddress]::TryParse($t, [ref]$ipObj)) { $ip = $ipObj.ToString() }
            else {
                $hostname = $t.ToLower()
                try { $ip = ([Net.Dns]::GetHostAddresses($hostname) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).ToString() }
                catch { Write-Warning "Could not resolve $hostname"; continue }
            }
            $k = "$ip|$hostname"
            if (-not $out.Contains($k)) { $out[$k] = [ordered]@{ ip = $ip; hostname = $hostname; extra = @() } }
            if ($extra) { $out[$k].extra += $extra }
        }
    }
    return ,([object[]]@($out.Values))
}

function ConvertFrom-PvPorts([string]$Spec) {
    if ($Spec -in @('all', '-', '1-65535', 'full')) { return 1..65535 }
    if ($Spec -eq 'checks') { return $Script:CheckPorts }
    if ($Spec -eq 'top1000') { return @($Script:CheckPorts + (1..1024)) | Sort-Object -Unique }
    $set = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($p in ($Spec -split ',')) {
        $p = $p.Trim(); if (-not $p) { continue }
        if ($p -match '^(\d*)-(\d*)$') {
            $a = 1; $b = 65535; if ($Matches[1]) { $a = [int]$Matches[1] }; if ($Matches[2]) { $b = [int]$Matches[2] }
            for ($i = $a; $i -le $b; $i++) { [void]$set.Add($i) }
        } else { [void]$set.Add([int]$p) }
    }
    return @($set)
}

function Get-PvSourceIp([string]$Ip) {
    try {
        $u = New-Object Net.Sockets.UdpClient
        $u.Connect($Ip, 9); $a = $u.Client.LocalEndPoint.Address.ToString(); $u.Close(); return $a
    } catch { return 'unknown' }
}

function Test-PvWindow {
    if (-not $Script:WindowSpec) { return $true }
    $now = (Get-Date).Hour * 60 + (Get-Date).Minute
    $s = $Script:WindowSpec[0]; $e = $Script:WindowSpec[1]
    if ($s -lt $e) { return ($now -ge $s -and $now -lt $e) } else { return ($now -ge $s -or $now -lt $e) }
}
function Wait-PvWindow {
    $told = $false
    while (-not (Test-PvWindow)) {
        if (-not $told) { Write-Host "[!] Outside the approved scan window ($Window) - paused. Ctrl-C to stop." -ForegroundColor Yellow; $told = $true }
        Start-Sleep -Seconds 30
    }
}
