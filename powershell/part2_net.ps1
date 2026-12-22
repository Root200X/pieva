
# ------------------------------------------------------------------------------------------------ network primitives
$Script:CertCallback = [System.Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) $true }

function Connect-PvTcp([string]$Ip, [int]$Port, [int]$Ms = $Timeout) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($Ip, $Port)
        if ($t.Wait($Ms) -and $c.Connected) { $c.ReceiveTimeout = $Ms; $c.SendTimeout = $Ms; $c.NoDelay = $true; return $c }
    } catch { }
    try { $c.Close() } catch { }
    return $null
}

function Read-PvStream($Stream, [int]$FirstMs = 1500, [int]$NextMs = 400, [int]$Max = 65536) {
    $buf = New-Object byte[] 8192
    $ms = New-Object IO.MemoryStream
    try { $Stream.ReadTimeout = $FirstMs } catch { }
    try {
        while ($ms.Length -lt $Max) {
            $n = $Stream.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $ms.Write($buf, 0, $n)
            try { $Stream.ReadTimeout = $NextMs } catch { }
        }
    } catch { }
    return ,$ms.ToArray()
}

function Send-PvBytes($Stream, [byte[]]$Bytes) { try { $Stream.Write($Bytes, 0, $Bytes.Length); $Stream.Flush(); return $true } catch { return $false } }
function Send-PvText($Stream, [string]$Text) { return (Send-PvBytes $Stream ($Script:Latin1.GetBytes($Text))) }
function ConvertTo-PvText([byte[]]$Bytes) { if (-not $Bytes) { return '' }; return $Script:Latin1.GetString($Bytes) }

function Get-PvTlsProtocols {
    $names = [enum]::GetNames([Security.Authentication.SslProtocols])
    $map = [ordered]@{}
    foreach ($n in @('Ssl3', 'Tls', 'Tls11', 'Tls12', 'Tls13')) { if ($names -contains $n) { $map[$n] = [Security.Authentication.SslProtocols]$n } }
    return $map
}
$Script:TlsProtos = Get-PvTlsProtocols
$Script:TlsDefault = [Security.Authentication.SslProtocols]0
foreach ($p in @('Tls', 'Tls11', 'Tls12', 'Tls13')) { if ($Script:TlsProtos.Contains($p)) { $Script:TlsDefault = $Script:TlsDefault -bor $Script:TlsProtos[$p] } }

function Open-PvTls($Client, [string]$Sni, $Protocols = $Script:TlsDefault) {
    $ssl = New-Object Net.Security.SslStream($Client.GetStream(), $false, $Script:CertCallback)
    $ssl.ReadTimeout = $Timeout; $ssl.WriteTimeout = $Timeout
    $ssl.AuthenticateAsClient($Sni, $null, $Protocols, $false)
    return $ssl
}

function Test-PvTlsQuick([string]$Ip, [int]$Port, [string]$Sni) {
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return $false }
    try { $s = Open-PvTls $c ($(if ($Sni) { $Sni } else { $Ip })); $s.Dispose(); return $true } catch { return $false } finally { $c.Close() }
}

function Send-PvUdp([string]$Ip, [int]$Port, [byte[]]$Bytes, [int]$Ms = 1500) {
    $u = New-Object Net.Sockets.UdpClient
    try {
        $u.Client.ReceiveTimeout = $Ms
        $u.Connect($Ip, $Port)
        [void]$u.Send($Bytes, $Bytes.Length)
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        return ,$u.Receive([ref]$ep)
    } catch { return ,([byte[]]@()) } finally { $u.Close() }
}

# ------------------------------------------------------------------------------------------------ discovery
function Invoke-PvPortScan($Hosts, [int[]]$PortList, [int]$Batch, [int]$Ms, [int]$PauseMs) {
    $open = New-Object System.Collections.ArrayList
    $jobs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($h in @($Hosts)) { foreach ($p in @($PortList)) { $jobs.Add([object[]]@([string]$h, [int]$p)) } }
    $total = $jobs.Count; $done = 0
    for ($i = 0; $i -lt $total; $i += $Batch) {
        if ($Script:WindowSpec) { Wait-PvWindow }
        $slice = $jobs.GetRange($i, [math]::Min($Batch, $total - $i))
        $pending = New-Object 'System.Collections.Generic.List[object]'
        foreach ($j in $slice) {
            $c = New-Object Net.Sockets.TcpClient
            $t = $null
            try { $t = $c.ConnectAsync($j[0], [int]$j[1]) } catch { }
            $pending.Add([object[]]@($c, $t, $j[0], $j[1]))
        }
        $tasks = @($pending | Where-Object { $_[1] } | ForEach-Object { $_[1] })
        if ($tasks.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$tasks, $Ms) } catch { } }
        foreach ($p in $pending) {
            $ok = $false
            try { $ok = ($p[1] -and $p[1].Status -eq 'RanToCompletion' -and $p[0].Connected) } catch { }
            if ($ok) { [void]$open.Add(@($p[2], [int]$p[3])); Write-Host ("    + Discovered open port {0}/tcp on {1}" -f $p[3], $p[2]) -ForegroundColor Green }
            try { $p[0].Close() } catch { }
        }
        $done += $slice.Count
        Write-Progress -Activity 'PieVa port discovery' -Status "$done / $total probes" -PercentComplete ([math]::Min(100, $done * 100 / [math]::Max(1, $total)))
        if ($PauseMs) { Start-Sleep -Milliseconds $PauseMs }
    }
    Write-Progress -Activity 'PieVa port discovery' -Completed
    return ,$open
}

# ------------------------------------------------------------------------------------------------ host discovery (ping)
$Script:PingTcpPorts = @(22, 80, 135, 139, 443, 445, 3389, 8080)

function Invoke-PvPingSweep([string[]]$Ips) {
    $state = @{}
    $tasks = @{}
    foreach ($ip in $Ips) { try { $tasks[$ip] = (New-Object Net.NetworkInformation.Ping).SendPingAsync($ip, 1500) } catch { } }
    if ($tasks.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tasks.Values), 3000) } catch { } }
    foreach ($ip in $tasks.Keys) {
        $t = $tasks[$ip]
        if ($t.Status -eq 'RanToCompletion' -and $t.Result.Status -eq 'Success') { $ttl = ''; if ($t.Result.Options) { $ttl = " ttl=$($t.Result.Options.Ttl)" }; $state[$ip] = "ICMP echo reply$ttl" }
    }
    $rest = @($Ips | Where-Object { -not $state.ContainsKey($_) })
    if ($rest.Count) {
        $pending = New-Object 'System.Collections.Generic.List[object]'
        foreach ($ip in $rest) { foreach ($p in $Script:PingTcpPorts) {
            $c = New-Object Net.Sockets.TcpClient; $t = $null
            try { $t = $c.ConnectAsync($ip, $p) } catch { }
            $pending.Add([object[]]@($ip, $p, $c, $t)) } }
        $all = @($pending | Where-Object { $_[3] } | ForEach-Object { $_[3] })
        if ($all.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$all, 2000) } catch { } }
        foreach ($x in $pending) {
            $ip = $x[0]; $t = $x[3]
            if (-not $state.ContainsKey($ip) -and $t) {
                if ($t.Status -eq 'RanToCompletion') { $state[$ip] = "TCP $($x[1]) open" }
                elseif ($t.Status -eq 'Faulted') {
                    $e = $t.Exception.InnerException
                    if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -eq 'ConnectionRefused') { $state[$ip] = "TCP $($x[1]) closed (RST)" }
                }
            }
            try { $x[2].Close() } catch { }
        }
    }
    return $state
}

$Script:PortNames = @{
    21 = 'ftp'; 22 = 'ssh'; 23 = 'telnet'; 25 = 'smtp'; 53 = 'domain'; 80 = 'http'; 110 = 'pop3'; 111 = 'rpcbind'
    135 = 'msrpc'; 139 = 'netbios-ssn'; 143 = 'imap'; 389 = 'ldap'; 443 = 'https'; 445 = 'microsoft-ds'; 465 = 'smtps'
    587 = 'submission'; 636 = 'ldaps'; 993 = 'imaps'; 995 = 'pop3s'; 1433 = 'ms-sql-s'; 1521 = 'oracle-tns'; 2049 = 'nfs'
    2375 = 'docker'; 2376 = 'docker'; 2525 = 'smtp'; 3268 = 'ldap'; 3269 = 'ldaps'; 3306 = 'mysql'; 3389 = 'ms-wbt-server'
    5432 = 'postgresql'; 5900 = 'vnc'; 5901 = 'vnc'; 5984 = 'couchdb'; 5985 = 'wsman'; 5986 = 'wsmans'; 6379 = 'redis'
    6443 = 'kubernetes'; 9200 = 'elasticsearch'; 10250 = 'kubelet'; 10255 = 'kubelet'; 11211 = 'memcache'; 27017 = 'mongodb'
    2323 = 'telnet'; 2222 = 'ssh'; 8080 = 'http'; 8443 = 'https'
}
$Script:NoTlsProbe = @(21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 445, 587, 1433, 2049, 2525, 3306, 3389, 5432, 5900, 5901, 6379, 11211, 27017, 2323, 2222)
$Script:NonHttp = @('ssh', 'ftp', 'smtp', 'submission', 'telnet', 'pop3', 'imap', 'mysql', 'ms-sql-s', 'microsoft-ds', 'netbios-ssn',
    'msrpc', 'ldap', 'domain', 'ms-wbt-server', 'redis', 'mongodb', 'postgresql', 'vnc', 'rpcbind', 'nfs', 'memcache', 'oracle-tns')

function Get-PvBannerName([string]$Banner, [byte[]]$Raw) {
    if ($Banner -match '^SSH-') { return 'ssh' }
    if ($Banner -match '^220[ -].*(FTP|FileZilla|Pure-FTPd|vsFTPd|ProFTPD|Serv-U)') { return 'ftp' }
    if ($Banner -match '^220[ -].*(SMTP|ESMTP|Postfix|Exim|Sendmail|Exchange|mail)') { return 'smtp' }
    if ($Banner -match '^220[ -]') { return 'ftp' }
    if ($Banner -match '^\+OK') { return 'pop3' }
    if ($Banner -match '^\* OK') { return 'imap' }
    if ($Banner -match '^RFB \d{3}\.\d{3}') { return 'vnc' }
    if ($Raw -and $Raw.Length -gt 5 -and $Raw[0] -eq 0xFF -and $Raw[1] -ge 0xFB) { return 'telnet' }
    if ($Raw -and $Raw.Length -gt 6 -and $Raw[4] -eq 0x0A -and $Raw[3] -eq 0) { return 'mysql' }
    if ($Banner -match '^HTTP/') { return 'http' }
    return ''
}

function Get-PvServiceInfo($Ip, [int]$Port, [string]$Hostname) {
    $svc = [ordered]@{ host = $Ip; port = $Port; proto = 'tcp'; name = ''; product = ''; version = ''; tunnel = ''; hostname = $Hostname; banner = '' }
    $sni = $Ip; if ($Hostname) { $sni = $Hostname }
    if ($Script:NoTlsProbe -notcontains $Port -and (Test-PvTlsQuick $Ip $Port $sni)) { $svc.tunnel = 'ssl' }
    $c = Connect-PvTcp $Ip $Port
    if ($c) {
        try {
            $stream = $c.GetStream()
            if ($svc.tunnel) { $stream = Open-PvTls $c $sni }
            $raw = Read-PvStream $stream 1500 300 4096
            $text = ConvertTo-PvText $raw
            $first = (($text -split "`n")[0]).Trim()
            $svc.banner = $first
            $svc.name = Get-PvBannerName $first $raw
            if (-not $svc.name) {
                [void](Send-PvText $stream "HEAD / HTTP/1.0`r`nHost: $sni`r`nUser-Agent: $($Script:UA)`r`n`r`n")
                $resp = ConvertTo-PvText (Read-PvStream $stream 2000 300 4096)
                if ($resp -match '^HTTP/') {
                    $svc.name = 'http'
                    $srv = Get-Rx $resp '^Server:\s*(.+)$'
                    if ($srv) { $svc.banner = $srv.Groups[1].Value.Trim() }
                }
            }
        } catch { } finally { try { $c.Close() } catch { } }
    }
    if (-not $svc.name -and $Script:PortNames.ContainsKey($Port)) { $svc.name = $Script:PortNames[$Port] }
    if ($svc.name -eq 'https') { $svc.name = 'http'; $svc.tunnel = 'ssl' }
    if ($svc.banner) {
        $pv = Get-Rx $svc.banner '([A-Za-z][\w.\-/ ]*?)[ /_-]v?(\d+(?:\.\d+)+[\w.\-]*)'
        if ($pv) { $svc.product = $pv.Groups[1].Value.Trim(); $svc.version = $pv.Groups[2].Value }
    }
    return $svc
}
