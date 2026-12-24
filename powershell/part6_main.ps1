
# ================================================================================================ runtime helpers
function Initialize-PvRuntime {
    $Script:NullDev = '/dev/null'; if ($Script:OnWindows) { $Script:NullDev = 'NUL' }
    $Script:Curl = $null; $Script:CurlName = 'curl'
    $cc = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cc) { $cc = Get-Command curl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($cc) { $Script:Curl = $cc.Source; $Script:CurlName = $(if ($Script:OnWindows) { 'curl.exe' } else { 'curl' }) }
    $ns = Get-Command nslookup -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $Script:NsLookup = $null; if ($ns) { $Script:NsLookup = $ns.Source }
    $Script:UA = $(if ($Engagement) { "PieVa-VAPT/$Engagement" } else { "PieVa-VAPT/$PieVaVersion" })
    $Script:SocMode = -not $Fast
}

# ---- background worker mode (started by the main scan for long-running checks)
if ($InternalDirsearch) {
    Initialize-PvRuntime
    $Script:ActivityLog = $InternalLog; $Script:SourceIps = @{}
    $svc = ConvertTo-PvHashtable (Get-Content $InternalDirsearch -Raw | ConvertFrom-Json)
    $r = $null
    try { $r = Invoke-PvCheckDirsearch $svc } catch { $r = New-PvResult 'dirsearch' $svc; $r.error = $_.Exception.Message }
    Complete-PvResult $r
    [IO.File]::WriteAllText($InternalOut, ($r | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))
    return
}

# ================================================================================================ engine selection
if ($Mode -eq 'ask') {
    $interactive = [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected
    $Mode = 'powershell'
    if ($interactive) {
        Write-Host "`nSelect scanning engine" -ForegroundColor White
        Write-Host '  1) PowerShell - built-in PowerShell/.NET engine (no install, no admin), PowerShell terminal evidence'
        Write-Host '  2) Kali       - Kali tools (here on Kali, or Kali in WSL on Windows), Kali terminal evidence'
        $ans = Read-Host 'engine [1]'
        if ($ans -match '^(2|kali)$') { $Mode = 'kali' }
    }
}
if ($Mode -eq 'kali') {
    $map = @('--mode', 'kali')
    $toLinuxPath = { param($p) $p }
    $wslPrefix = @()
    $useWsl = $false
    if ($Script:OnWindows) {
        $distro = $null
        if (Get-Command wsl.exe -ErrorAction SilentlyContinue) { $distro = (& wsl.exe -l -q 2>$null) -replace "`0", '' | Where-Object { $_ -match 'kali' } | Select-Object -First 1 }
        if ($distro) {
            $useWsl = $true; $distro = $distro.Trim()
            $toLinuxPath = { param($p) (& wsl.exe -d $distro wslpath -a ($p -replace '\\', '/')).Trim() }
        } else {
            Write-Host '[!] Kali engine needs Kali Linux (WSL: wsl --install -d kali-linux, then ./install.sh inside Kali). Using the PowerShell engine instead.' -ForegroundColor Yellow
            $Mode = 'powershell'
        }
    } elseif (-not (Get-Command pieva -CommandType Application -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Kali edition 'pieva' not installed here (run ./install.sh). Using the PowerShell engine instead." -ForegroundColor Yellow
        $Mode = 'powershell'
    }
    if ($Mode -eq 'kali') {
        foreach ($t in $Target) { $map += @('-t', $t) }
        if ($TargetFile) { $map += @('-T', (& $toLinuxPath ([IO.Path]::GetFullPath($TargetFile)))) }
        if ($Ports -in @('checks', 'full', 'top1000')) { $map += @('--profile', @{checks = 'checks'; full = 'full'; top1000 = 'standard' }[$Ports]) }
        elseif ($Ports -and $Ports -ne 'all') { $map += @('-p', $Ports) }
        if ($Checks -and $Checks -ne 'all') { $map += @('-m', $Checks) } else { $map += @('-m', 'all') }
        if ($Fast) { $map += '--fast' }
        foreach ($kv in @(@('--engagement', $Engagement), @('--project', $Project), @('--window', $Window), @('--prompt', $Prompt), @('--style', $Style))) { if ($kv[1]) { $map += @($kv[0], $kv[1]) } }
        $map += @('-o', (& $toLinuxPath ([IO.Path]::GetFullPath($OutDir))))
        $cf = $ClockFormat -creplace 'HH', '%H' -creplace 'mm', '%M' -creplace 'ss', '%S' -creplace 'yyyy', '%Y' -creplace 'MMM', '%b' -creplace 'ddd', '%a' -creplace 'dd', '%d'
        $map += @('--clock-format', $cf)
        if ($NoPng) { $map += '--no-png' }; if ($NoSafePng) { $map += '--no-safe-png' }; if ($NoUdp) { $map += '--no-udp' }
        if ($useWsl) {
            Write-Host "[*] Kali engine via WSL ($distro): sudo pieva $($map -join ' ')" -ForegroundColor Cyan
            & wsl.exe -d $distro -- sudo pieva @map
        } else {
            Write-Host "[*] Kali engine: pieva $($map -join ' ')" -ForegroundColor Cyan
            & pieva @map
        }
        return
    }
}
if (-not $Style) { $Style = 'powershell' }

# ================================================================================================ main
$Script:PingSkipped = @()
$Script:Interactive = [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected
$raw = @()
if ($Target) { $raw += $Target }
if ($TargetFile) { $raw += (Get-Content $TargetFile | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }) }
if (-not $raw.Count) { $raw = @(Read-Host 'Targets (IP / CIDR / range / host)') }
$targets = ConvertFrom-PvTargets $raw
if (-not $targets.Count) { Write-Host '[!] No valid targets.' -ForegroundColor Red; return }

Write-Host @'

   ____  _      __     __
  |  _ \(_) ___ \ \   / /_ _
  | |_) | |/ _ \ \ \ / / _` |
  |  __/| |  __/  \ V / (_| |
  |_|   |_|\___|   \_/ \__,_|
'@ -ForegroundColor Cyan
Write-Host "  PieVa for PowerShell v$PieVaVersion  by $PieVaAuthor  -  agentless network VA (no install, no admin)" -ForegroundColor Green
Write-Host "  For authorised security testing only.`n" -ForegroundColor Yellow

# ---- environment
$runId = Get-Date -Format 'run_yyyyMMdd_HHmmss'
$Script:Out = [IO.Path]::GetFullPath((Join-Path $OutDir $runId))
[void](New-Item -ItemType Directory -Path $Script:Out -Force)
Initialize-PvRuntime

# ---- prompt identity / terminal style
$user = $env:USERNAME; if (-not $user) { $user = $env:USER }; if (-not $user) { $user = 'tester' }
$comp = $env:COMPUTERNAME; if (-not $comp) { $comp = [Net.Dns]::GetHostName() }
$Script:KaliUser = 'kali'; $Script:KaliHost = 'kali'; $Script:KaliRoot = $false
if ($Prompt -match '^(.+)@(.+)$') { $Script:KaliUser = $Matches[1]; $Script:KaliHost = $Matches[2]; $user = $Matches[1]; $Script:KaliRoot = ($Matches[1] -eq 'root') }
$Script:KaliLine1 = "┌──($($Script:KaliUser)㉿$($Script:KaliHost))-[~]"
$Script:KaliLine2 = $(if ($Script:KaliRoot) { '└─# ' } else { '└─$ ' })
$Script:PromptText = "PS C:\Users\$user> "
$isAdmin = $false
if ($Script:OnWindows) { try { $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { } }
$Script:WindowTitle = $(if ($isAdmin) { 'Administrator: Windows PowerShell' } else { 'Windows PowerShell' })
$Script:CanDraw = $false
if (-not $NoPng -and $Script:OnWindows) {
    try {
        & {
            Add-Type -AssemblyName System.Drawing -ErrorAction Stop
            $tb = New-Object Drawing.Bitmap(2, 2); $tb.Dispose()
            $fam = @((New-Object Drawing.Text.InstalledFontCollection).Families | ForEach-Object { $_.Name })
            $Script:FontName = 'Consolas'
            if ($Style -eq 'kali') { foreach ($f in @('Fira Code', 'Cascadia Mono', 'DejaVu Sans Mono', 'Consolas')) { if ($fam -contains $f) { $Script:FontName = $f; break } } }
            elseif ($fam -notcontains 'Consolas') { foreach ($f in @('Cascadia Mono', 'Courier New')) { if ($fam -contains $f) { $Script:FontName = $f; break } } }
            $wide = 'Malgun Gothic'; if ($fam -notcontains $wide) { $wide = 'Segoe UI Symbol' }
            $Script:WideFont = New-Object Drawing.Font($wide, 13, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
            $Script:CanDraw = $true
        }
    } catch { Write-Host "[!] PNG screenshots unavailable ($($_.Exception.Message)). The HTML report has the same PoC views." -ForegroundColor Yellow }
} elseif (-not $NoPng) {
    Write-Host "[i] Not on Windows: PNG screenshots are produced by 'pieva --rebuild <run folder>' (Kali edition). HTML PoC report is written here." -ForegroundColor Yellow
}

# ---- SOC-friendly defaults
$soc = -not $Fast
$batch = 1000; $connMs = 700; $pauseMs = 0; $probeDelay = 0
if ($soc) { $batch = 150; $connMs = 1000; $pauseMs = 500; $probeDelay = 1 }
$Script:WindowSpec = $null
if ($Window) {
    if ($Window -match '^(\d{1,2}):?(\d{2})?-(\d{1,2}):?(\d{2})?$') { $Script:WindowSpec = @(([int]$Matches[1] * 60 + [int]("0" + $Matches[2])), ([int]$Matches[3] * 60 + [int]("0" + $Matches[4]))) }
    else { Write-Host "[!] Invalid -Window '$Window' (use HH:MM-HH:MM)" -ForegroundColor Red; return }
}
$Script:SourceIps = @{}
foreach ($t in $targets) { $Script:SourceIps[$t.ip] = Get-PvSourceIp $t.ip; if ($t.hostname) { $Script:SourceIps[$t.hostname] = $Script:SourceIps[$t.ip] } }
$srcs = ($Script:SourceIps.Values | Sort-Object -Unique) -join ', '
$Script:ActivityLog = Join-Path $Script:Out 'scan_activity_log.csv'
Write-PvCsvRow $Script:ActivityLog @('started', 'finished', 'source_ip', 'target', 'port', 'proto', 'check', 'command', 'exit_code')
$Script:Meta = [ordered]@{
    title = "PieVa - Network Vulnerability Assessment Report$(if ($Project) { " - $Project" })"; project = $Project; engagement = $Engagement
    started = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); finished = ''; version = "$PieVaVersion (PowerShell)"; scanner = "$user@$comp"
    targets = ($raw -join ', '); source_ips = $srcs; user_agent = $Script:UA; window = $Window
    mode = $(if ($soc) { 'SOC-friendly (low impact)' } else { 'fast' }); platform = 'windows-powershell'; style = $Style; checks = @()
    hosts_active = $null; hosts_inactive = $null
}
$profileDesc = $(if ($soc) { "SOC-friendly: TCP connect scan, $batch parallel probes, ${pauseMs}ms pause between batches, 1 check at a time, ${probeDelay}s between checks" } else { 'fast' })
$notice = @(
    'VULNERABILITY ASSESSMENT - SOC NOTIFICATION', ('=' * 46),
    "Engagement ID      : $(if ($Engagement) { $Engagement } else { '-' })", "Client / project   : $(if ($Project) { $Project } else { '-' })",
    "Prepared           : $(Get-Date -Format 'yyyy-MM-dd HH:mm zzz')", "Scanner host       : $user@$comp (PieVa for PowerShell)",
    "Source IP(s)       : $srcs", "HTTP User-Agent    : $($Script:UA)", "Approved window    : $(if ($Window) { $Window } else { 'not restricted' })",
    "Scan profile       : $profileDesc", '', 'Targets in scope:') + ($raw | ForEach-Object { "  - $_" }) + @('',
    'Activity: TCP port discovery, service identification, TLS/SSH configuration review, unauthenticated service checks',
    '(SMB, RDP, LDAP, DNS, SNMP, FTP, SMTP, databases, web headers). No exploitation, no DoS tests, no data modification.',
    'Expected detections: port scan / network sweep, anonymous-login attempts, failed-auth events, web scanner User-Agent.',
    '', 'A per-command activity log (scan_activity_log.csv) with timestamps is kept for alert correlation.')
[IO.File]::WriteAllText((Join-Path $Script:Out 'SOC_notification.txt'), ($notice -join "`r`n"), [Text.Encoding]::UTF8)
Write-Host "[+] SOC notice: $(Join-Path $Script:Out 'SOC_notification.txt')  (share with the client SOC before scanning)" -ForegroundColor Green
Write-Host "    source IP(s): $srcs | User-Agent: $($Script:UA) | window: $(if ($Window) { $Window } else { 'any' }) | mode: $($Script:Meta.mode) | style: $Style"
Write-Host "[*] $($targets.Count) target(s) | output -> $($Script:Out)" -ForegroundColor Cyan

# ---- host discovery (ping): active / not active
$ips = @($targets | ForEach-Object { $_.ip } | Sort-Object -Unique)
if (-not $NoPing) {
    Write-Host "[*] Host discovery (ICMP echo + TCP ping on $($Script:PingTcpPorts -join ',')) on $($ips.Count) host(s)" -ForegroundColor Cyan
    [void](Write-PvLog (Get-PvNow) (Get-PvNow) 'discovery' 0 'icmp/tcp' 'ping' "Ping sweep (ICMP echo, TCP $($Script:PingTcpPorts -join ',')) of $($ips.Count) hosts")
    $alive = Invoke-PvPingSweep $ips
    $live = @($ips | Where-Object { $alive.ContainsKey($_) }); $dead = @($ips | Where-Object { -not $alive.ContainsKey($_) })
    $nameOf = { param($ip) $n = @($targets | Where-Object { $_.ip -eq $ip -and $_.hostname } | ForEach-Object { $_.hostname }); if ($n.Count) { "$ip  ($($n -join ', '))" } else { $ip } }
    [IO.File]::WriteAllText((Join-Path $Script:Out 'live_hosts.txt'), (($live | ForEach-Object { & $nameOf $_ }) -join "`r`n") + $(if ($live.Count) { "`r`n" }), [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $Script:Out 'not_live_hosts.txt'), (($dead | ForEach-Object { & $nameOf $_ }) -join "`r`n") + $(if ($dead.Count) { "`r`n" }), [Text.Encoding]::ASCII)
    $hs = Join-Path $Script:Out 'host_status.csv'; Write-PvCsvRow $hs @('ip', 'status', 'reason')
    foreach ($ip in $live) { Write-PvCsvRow $hs @($ip, 'active', $alive[$ip]) }
    foreach ($ip in $dead) { Write-PvCsvRow $hs @($ip, 'not active', 'no ICMP reply, no TCP response') }
    $Script:Meta.hosts_active = $live.Count; $Script:Meta.hosts_inactive = $dead.Count
    Write-Host "    active: $($live.Count)   not active: $($dead.Count)   -> live_hosts.txt / not_live_hosts.txt" -ForegroundColor Green
    if ($PingOnly) { Write-Host "[+] Host lists in $($Script:Out)" -ForegroundColor Green; return }
    $ips = $live
    $targets = @($targets | Where-Object { $live -contains $_.ip })
    $Script:PingSkipped = @($dead)
    if (-not $ips.Count) {
        Write-Host "[!] No host answered ping (ICMP + TCP $($Script:PingTcpPorts -join ',')). Firewalls often block these probes." -ForegroundColor Yellow
        $go = $false
        if ($Script:Interactive) { $go = (Read-Host '    Port-scan all targets anyway (like nmap -Pn)? [Y/n]') -notmatch '^(n|no)$' }
        if (-not $go) { Write-Host '    Re-run with -NoPing to scan them anyway.'; return }
        $ips = $dead; $targets = @(ConvertFrom-PvTargets $raw); $Script:PingSkipped = @()
    }
}
# ---- port coverage
if (-not $PSBoundParameters.ContainsKey('Ports') -and $Script:Interactive) {
    Write-Host "`nPort coverage" -ForegroundColor White
    Write-Host '  1) Full scan    - all 65535 TCP ports (complete, slower on big scopes)'
    Write-Host "  2) Check ports  - only the $($Script:CheckPorts.Count) ports PieVa's checks test (fastest)"
    Write-Host '  3) Top ports    - 1-1024 + check ports'
    $ans = Read-Host 'coverage [1]'
    $Ports = @{ '2' = 'checks'; '3' = 'top1000' }[$ans]; if (-not $Ports) { $Ports = 'all' }
}
$Script:Meta.coverage = $Ports

# ---- discovery
$portList = ConvertFrom-PvPorts $Ports
foreach ($t in $targets) { foreach ($e in $t.extra) { if ($portList -notcontains $e) { $portList += $e } } }
if ($Script:WindowSpec) { Wait-PvWindow }
Write-Host "[*] Phase 1: TCP sweep of $($portList.Count) ports on $($ips.Count) host(s)" -ForegroundColor Cyan
[void](Write-PvLog (Get-PvNow) (Get-PvNow) 'discovery' 0 'tcp' 'discovery' "TCP connect sweep: $($portList.Count) ports x $($ips.Count) hosts (batch $batch, timeout ${connMs}ms)")
$open = Invoke-PvPortScan $ips $portList $batch $connMs $pauseMs
# firewall / SYN-proxy guard: a host 'open' on >1000 ports answers everything - keep only the check ports (no false positives)
$byHost = @{}; foreach ($o in $open) { $byHost[$o[0]] = 1 + [int]$byHost[$o[0]] }
foreach ($h in @($byHost.Keys)) {
    if ($byHost[$h] -gt 1000) {
        Write-Host "[!] $h answered on $($byHost[$h]) ports (firewall/SYN proxy) - keeping only check ports" -ForegroundColor Yellow
        $open = @($open | Where-Object { $_[0] -ne $h -or $Script:CheckPorts -contains $_[1] })
    }
}
if (-not @($open).Count) {
    Write-Host "`n[!] Discovery found 0 open ports - there is nothing for the checks to test." -ForegroundColor Yellow
    if ($Script:PingSkipped.Count -gt 0) { Write-Host "     - $($Script:PingSkipped.Count) host(s) did not answer ping and were NOT scanned (not_live_hosts.txt) -> re-run with -NoPing" }
    Write-Host '     - a firewall between this host and the targets drops the probes (try another segment / jump box)'
    Write-Host '     - wrong targets / VPN not connected (try: Test-NetConnection <ip> -Port 443)'
    Write-Host "[+] Host lists and logs in $($Script:Out)" -ForegroundColor Green
    return
}
Write-Host "[*] Phase 2: identifying $($open.Count) open port(s) (TLS / HTTP / banner)" -ForegroundColor Cyan
$Script:Services = New-Object Collections.ArrayList
foreach ($o in $open) {
    foreach ($t in @($targets | Where-Object { $_.ip -eq $o[0] })) {
        $svc = Get-PvServiceInfo $o[0] $o[1] $t.hostname
        [void]$Script:Services.Add($svc)
    }
}
$Script:Services | Sort-Object host, port | Format-Table @{ n = 'Host'; e = { $_.host } }, @{ n = 'Hostname'; e = { $_.hostname } }, @{ n = 'Port'; e = { "$($_.port)/tcp" } },
    @{ n = 'Service'; e = { $_.name } }, @{ n = 'TLS'; e = { if ($_.tunnel) { 'yes' } } }, @{ n = 'Banner'; e = { $b = [string]$_.banner; if ($b.Length -gt 60) { $b.Substring(0, 60) } else { $b } } } -AutoSize | Out-Host

# ---- plan + run checks
$wanted = @($Script:CheckList.Keys); if ($Checks -and $Checks -ne 'all') { $wanted = @($Checks -split ',' | ForEach-Object { $_.Trim().ToLower() }) }
$jobs = New-Object Collections.ArrayList
foreach ($s in $Script:Services) { foreach ($c in (Get-PvChecksFor $s)) { if ($wanted -contains $c) { [void]$jobs.Add(@($c, $s)) } } }
if (-not $NoUdp) {
    foreach ($t in $targets) {
        if ($wanted -contains 'dns') { [void]$jobs.Add(@('dns', [ordered]@{ host = $t.ip; port = 53; proto = 'udp'; name = 'domain'; product = ''; version = ''; tunnel = ''; hostname = $t.hostname; banner = '' })) }
        if ($wanted -contains 'snmp') { [void]$jobs.Add(@('snmp', [ordered]@{ host = $t.ip; port = 161; proto = 'udp'; name = 'snmp'; product = ''; version = ''; tunnel = ''; hostname = $t.hostname; banner = '' })) }
    }
}
$Script:Results = New-Object Collections.ArrayList
function Show-PvIssues($r) {
    foreach ($i in $r.issues) {
        $tag = 'VULN  '; $col = 'Red'; if ($i.manual) { $tag = 'MANUAL'; $col = 'Yellow' }
        Write-Host ("  {0} {1,-26} {2,-11} [{3}] {4}" -f $tag, (Get-PvLabel $r), $r.check, $i.severity, $i.title) -ForegroundColor $col
    }
    if ($r.status -eq 'ERROR') { Write-Host ("  ERR    {0,-26} {1,-11} {2}" -f (Get-PvLabel $r), $r.check, $r.error) -ForegroundColor Magenta }
}
# long-running checks (dirsearch) run in background PowerShell processes while the other checks continue
$bgQueue = New-Object Collections.Queue; $bgRunning = New-Object Collections.ArrayList
$bgDir = Join-Path $Script:Out '.background'; $bgMax = $(if ($soc) { 1 } else { 3 })
$fgJobs = @($jobs | Where-Object { $_[0] -ne 'dirsearch' })
foreach ($j in @($jobs | Where-Object { $_[0] -eq 'dirsearch' })) { $bgQueue.Enqueue($j) }
$psExe = (Get-Process -Id $PID).Path
function Start-PvBackground {
    while ($bgRunning.Count -lt $bgMax -and $bgQueue.Count) {
        $j = $bgQueue.Dequeue()
        if (-not (Test-Path $bgDir)) { [void](New-Item -ItemType Directory -Path $bgDir -Force) }
        $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $in = Join-Path $bgDir "$id.svc.json"; $outF = Join-Path $bgDir "$id.result.json"
        [IO.File]::WriteAllText($in, ($j[1] | ConvertTo-Json -Depth 4))
        $a = "-NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode powershell -InternalDirsearch `"$in`" -InternalOut `"$outF`" -InternalLog `"$($Script:ActivityLog)`" -Timeout $Timeout"
        if ($Engagement) { $a += " -Engagement `"$Engagement`"" }; if ($Fast) { $a += ' -Fast' }; if ($Wordlist) { $a += " -Wordlist `"$([IO.Path]::GetFullPath($Wordlist))`"" }
        $psi = New-Object Diagnostics.ProcessStartInfo($psExe, $a); $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        [void]$bgRunning.Add(@{ proc = [Diagnostics.Process]::Start($psi); out = $outF; svc = $j[1] })
    }
}
function Receive-PvBackground {
    foreach ($b in @($bgRunning)) {
        if (-not $b.proc.HasExited) { continue }
        $bgRunning.Remove($b)
        $r = $null
        if (Test-Path $b.out) { try { $r = ConvertTo-PvHashtable (Get-Content $b.out -Raw | ConvertFrom-Json) } catch { } }
        if (-not $r) { $r = New-PvResult 'dirsearch' $b.svc; $r.error = 'background dirsearch failed' ; Complete-PvResult $r }
        [void]$Script:Results.Add($r); Show-PvIssues $r
    }
}
if ($bgQueue.Count) {
    Start-PvBackground
    Write-Host "[*] $($bgQueue.Count + $bgRunning.Count) dirsearch job(s) running in the background - other checks continue in parallel" -ForegroundColor Cyan
}
Write-Host "[*] Running $($fgJobs.Count) checks ($($Script:Meta.mode))" -ForegroundColor Cyan
$n = 0
$jobs = $fgJobs
foreach ($j in $jobs) {
    $n++
    if ($Script:WindowSpec) { Wait-PvWindow }
    if ($probeDelay) { Start-Sleep -Seconds $probeDelay }
    Write-Progress -Activity 'PieVa checks' -Status "$($j[0]) on $($j[1].host):$($j[1].port)" -PercentComplete ($n * 100 / [math]::Max(1, $jobs.Count))
    $r = $null
    try { $r = Invoke-PvCheck $j[0] $j[1] } catch { $r = New-PvResult $j[0] $j[1]; $r.error = $_.Exception.Message }
    if (-not $r) { continue }
    Complete-PvResult $r
    [void]$Script:Results.Add($r)
    Show-PvIssues $r
    Receive-PvBackground; Start-PvBackground
}
Write-Progress -Activity 'PieVa checks' -Completed
if ($bgRunning.Count -or $bgQueue.Count) { Write-Host '[*] Waiting for background dirsearch job(s) to finish...' -ForegroundColor Cyan }
while ($bgRunning.Count -or $bgQueue.Count) { Start-Sleep -Seconds 2; Receive-PvBackground; Start-PvBackground }
if (Test-Path $bgDir) { Remove-Item $bgDir -Recurse -Force -ErrorAction SilentlyContinue }

# ---- evidence + reports
Write-Host '[*] Writing evidence and reports...' -ForegroundColor Cyan
foreach ($r in $Script:Results) { Write-PvEvidence $r }
$Script:Meta.finished = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
$Script:Meta.checks = @($Script:Results | ForEach-Object { $_.check } | Sort-Object -Unique)
Write-PvJson
Write-PvCsvReports
try { Write-PvXlsx (Join-Path $Script:Out 'PieVa_VA_Report.xlsx') } catch { Write-Host "[!] XLSX failed: $($_.Exception.Message)" -ForegroundColor Yellow }
Write-PvHtml (Join-Path $Script:Out 'PieVa_VA_Report.html')

$tcAll = @(); foreach ($r in $Script:Results) { foreach ($t in $r.tests) { $tcAll += (Get-PvTestStatus $r $t.issue.key) } }
Write-Host ''
Write-Host ("[*] Test cases: {0} vulnerable, {1} manual, {2} not vulnerable" -f @($tcAll | Where-Object { $_ -eq 'Vulnerable' }).Count, @($tcAll | Where-Object { $_ -eq 'Manual Verification' }).Count, @($tcAll | Where-Object { $_ -eq 'Not Vulnerable' }).Count) -ForegroundColor Cyan
Write-Host "[+] Excel : $(Join-Path $Script:Out 'PieVa_VA_Report.xlsx')" -ForegroundColor Green
Write-Host "[+] HTML  : $(Join-Path $Script:Out 'PieVa_VA_Report.html')" -ForegroundColor Green
if ($Script:CanDraw -and -not $NoPng) { Write-Host "[+] PoCs  : $(Join-Path $Script:Out 'findings')  and  $(Join-Path $Script:Out 'not_vulnerable')" -ForegroundColor Green }
Write-Host "[+] Done. Results in $($Script:Out)" -ForegroundColor Green
