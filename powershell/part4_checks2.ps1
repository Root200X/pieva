
# ------------------------------------------------------------------------------------------------ FTP / SMTP / cleartext
function Invoke-PvCheckFtp($Svc) {
    $r = New-PvResult 'ftp' $Svc
    $t1 = Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('AUTH TLS')
    $t2 = Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('USER anonymous', 'PASS pieva@example.com', 'QUIT') -NoBanner
    $out = Add-PvStep $r "Test-PvFtp -Target $($Svc.host) -Port $($Svc.port)" ($t1.TrimEnd() + "`n" + $t2)
    if ($out -match '^Connection to .* failed') { $r.error = 'FTP not reachable'; return $r }
    Add-PvTested $r 'ftp_anon' '^530'
    Add-PvTested $r 'ftp_cleartext' '^234'
    Add-PvTested $r 'banner_version' '^220[ -]'
    if (Test-Rx $t2 '^230') { Add-PvIssue $r 'ftp_anon' @('^230') }
    if (Test-Rx $t1 '^(500|502|504|530|534)\b') { Add-PvIssue $r 'ftp_cleartext' @('^(500|502|504|530|534)\b') }
    $ban = Get-Rx $t1 '^220[ -](.*)$'
    if ($ban -and $ban.Groups[1].Value -match '\d+\.\d+') { Add-PvIssue $r 'banner_version' @('^220[ -]') $ban.Groups[1].Value.Trim() }
    return $r
}

function Invoke-PvCheckSmtp($Svc) {
    $r = New-PvResult 'smtp' $Svc
    $o = Add-PvStep $r "Test-PvSmtp -Target $($Svc.host) -Port $($Svc.port)" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('EHLO pieva.local', 'VRFY root', 'QUIT') 2500)
    if (-not (Test-Rx $o '^220')) { $r.error = 'No SMTP greeting'; return $r }
    Add-PvTested $r 'smtp_notls' '^250[- ]STARTTLS'
    Add-PvTested $r 'smtp_vrfy' '^(502|550|500|252 2\.\d\.\d Cannot)'
    Add-PvTested $r 'smtp_auth_clear' '^250[- ]STARTTLS'
    Add-PvTested $r 'banner_version' '^220[- ]'
    if (-not (Test-Rx $o '^250[- ]STARTTLS')) { Add-PvIssue $r 'smtp_notls' @('^250[- ]') }
    if (Test-Rx $o '^250[- ]AUTH.*\b(PLAIN|LOGIN)\b') { Add-PvIssue $r 'smtp_auth_clear' @('^250[- ]AUTH') }
    if (Test-Rx $o '^(250|251|252)[ -](2\.\d\.\d\s+)?\S*(root|<)') { Add-PvIssue $r 'smtp_vrfy' @('^(250|251|252)[ -]') }
    $ban = Get-Rx $o '^220[- ](.*)$'
    if ($ban -and $ban.Groups[1].Value -match '(\d+\.\d+|Postfix|Exim|Sendmail|Microsoft ESMTP|Exchange)') { Add-PvIssue $r 'banner_version' @('^220[- ]') $ban.Groups[1].Value.Trim() }
    return $r
}

function Invoke-PvCheckCleartext($Svc) {
    $r = New-PvResult 'cleartext' $Svc
    switch ($Svc.name) {
        'telnet' {
            $o = Add-PvStep $r "Test-NetConnection -ComputerName $($Svc.host) -Port $($Svc.port); Get-PvBanner -Target $($Svc.host) -Port $($Svc.port)" (
                "TcpTestSucceeded : True`nConnected to $($Svc.host):$($Svc.port) (telnet)`n" + ((Invoke-PvTranscript $Svc.host ([int]$Svc.port) @()) -replace '[^\x09\x0A\x20-\x7E]', ''))
            Add-PvIssue $r 'telnet' @('^(TcpTestSucceeded|Connected to)')
        }
        'pop3' {
            $o = Add-PvStep $r "Test-PvPop3 -Target $($Svc.host) -Port $($Svc.port)" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('CAPA', 'QUIT'))
            Add-PvTested $r 'mail_cleartext' '^STLS'
            if (-not (Test-Rx $o '^STLS')) { Add-PvIssue $r 'mail_cleartext' @('^\+OK') }
        }
        'imap' {
            $o = Add-PvStep $r "Test-PvImap -Target $($Svc.host) -Port $($Svc.port)" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('a1 CAPABILITY', 'a2 LOGOUT'))
            Add-PvTested $r 'mail_cleartext' 'STARTTLS'
            if (-not (Test-Rx $o 'STARTTLS')) { Add-PvIssue $r 'mail_cleartext' @('CAPABILITY') }
            elseif (-not (Test-Rx $o 'LOGINDISABLED')) { Add-PvIssue $r 'mail_plain_login' @('CAPABILITY') }
        }
        default { $r.status = 'N/A' }
    }
    return $r
}

# ------------------------------------------------------------------------------------------------ LDAP
function Invoke-PvCheckLdap($Svc) {
    $r = New-PvResult 'ldap' $Svc
    try { Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop } catch { $r.error = 'System.DirectoryServices.Protocols not available'; return $r }
    $srv = "$($Svc.host):$($Svc.port)"
    $L = New-Object Collections.Generic.List[string]
    $L.Add(('{0,-22}: {1}' -f 'LDAP server', $srv))
    $isAd = $false; $base = ''
    try {
        $conn = New-Object DirectoryServices.Protocols.LdapConnection($srv)
        $conn.AuthType = [DirectoryServices.Protocols.AuthType]::Anonymous
        $conn.SessionOptions.ProtocolVersion = 3
        $conn.Timeout = [TimeSpan]::FromSeconds(15)
        $conn.Bind()
        $L.Add(('{0,-22}: {1}' -f 'Anonymous bind', 'success'))
        $req = New-Object DirectoryServices.Protocols.SearchRequest('', '(objectClass=*)', 'Base', @('defaultNamingContext', 'namingContexts', 'dnsHostName', 'domainFunctionality'))
        $res = $conn.SendRequest($req)
        $e = $res.Entries[0]
        foreach ($a in @('defaultNamingContext', 'dnsHostName', 'domainFunctionality')) {
            if ($e.Attributes.Contains($a)) { $v = [string]$e.Attributes[$a][0]; $L.Add(('{0,-22}: {1}' -f $a, $v)); if ($a -eq 'defaultNamingContext') { $base = $v }; if ($a -eq 'domainFunctionality') { $isAd = $true } }
        }
        if (-not $base -and $e.Attributes.Contains('namingContexts')) { $base = [string]$e.Attributes['namingContexts'][0] }
        if ($base) {
            try {
                $req2 = New-Object DirectoryServices.Protocols.SearchRequest($base, '(objectClass=*)', 'Subtree', @('dn'))
                $req2.SizeLimit = 15
                $res2 = $conn.SendRequest($req2)
                $L.Add(('{0,-22}: {1} entries returned (base {2})' -f 'Subtree search', $res2.Entries.Count, $base))
                foreach ($x in $res2.Entries) { $L.Add("dn: $($x.DistinguishedName)") }
            } catch [DirectoryServices.Protocols.DirectoryOperationException] {
                $L.Add(('{0,-22}: {1}' -f 'Subtree search', $_.Exception.Message))
                foreach ($x in $_.Exception.Response.Entries) { $L.Add("dn: $($x.DistinguishedName)") }
            } catch { $L.Add(('{0,-22}: {1}' -f 'Subtree search', $_.Exception.Message)) }
        }
        $conn.Dispose()
    } catch { $L.Add(('{0,-22}: {1}' -f 'Anonymous bind', $_.Exception.Message)) }
    $o = Add-PvStep $r "Test-PvLdap -Server $srv -Anonymous" ($L -join "`n")
    if (Test-Rx $o 'server is unavailable|not reachable') { $r.error = 'LDAP not reachable'; return $r }
    Add-PvTested $r 'ldap_anon' '(successful bind must be completed|Operations error|0 entries returned|Anonymous bind\s+: (?!success))'
    $n = Get-Rx $o 'Subtree search\s+: (\d+) entries'
    if ($n -and [int]$n.Groups[1].Value -gt 0) { Add-PvIssue $r 'ldap_anon' @('^(dn:|Subtree search)') "$($n.Groups[1].Value)+ objects readable under $base" }
    if ($isAd) {
        $msg = ''
        try {
            $c2 = New-Object DirectoryServices.Protocols.LdapConnection($srv)
            $c2.AuthType = [DirectoryServices.Protocols.AuthType]::Basic
            $c2.SessionOptions.ProtocolVersion = 3
            $c2.Bind((New-Object Net.NetworkCredential('pieva-probe@invalid.local', 'PieVa-Invalid-1')))
            $msg = 'bind succeeded (unexpected)'
        } catch [DirectoryServices.Protocols.LdapException] { $msg = "$($_.Exception.ErrorCode) $($_.Exception.Message) $($_.Exception.ServerErrorMessage)" }
        catch { $msg = $_.Exception.Message }
        $o2 = Add-PvStep $r "Test-PvLdap -Server $srv -SimpleBind 'pieva-probe@invalid.local'" ('{0,-22}: {1}' -f 'Simple bind (cleartext)', $msg.Trim())
        Add-PvTested $r 'ldap_signing' '(^.*\b8\b|strong|Stronger)'
        if (Test-Rx $o2 '\b49\b|invalid credentials|credential is invalid') { Add-PvIssue $r 'ldap_signing' @('Simple bind') 'Simple bind over cleartext LDAP processed (no strongerAuthRequired)' }
    }
    return $r
}

# ------------------------------------------------------------------------------------------------ DNS / SNMP (UDP)
$Script:DnsQuery = [byte[]](0x50,0x56,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x03) + [Text.Encoding]::ASCII.GetBytes('www') +
    [byte[]](0x07) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]](0x03) + [Text.Encoding]::ASCII.GetBytes('com') + [byte[]](0x00,0x00,0x01,0x00,0x01)

function Invoke-PvCheckDns($Svc) {
    $resp = Send-PvUdp $Svc.host 53 $Script:DnsQuery 1500
    if ($resp.Length -lt 12) { return $null }   # no DNS server answering on UDP 53
    $r = New-PvResult 'dns' $Svc
    if ($Script:NsLookup) {
        $o = Add-PvStep $r "nslookup -timeout=3 -retry=1 www.example.com $($Svc.host)" ((& $Script:NsLookup '-timeout=3' '-retry=1' 'www.example.com' $Svc.host 2>&1 | Out-String))
    } else {
        $flags = ($resp[2] * 256) + $resp[3]; $an = ($resp[6] * 256) + $resp[7]; $rc = $flags -band 0xF
        $o = Add-PvStep $r "Resolve-PvDns -Server $($Svc.host) -Name www.example.com -Recurse" ("rcode  : $rc`nRA     : $([bool]($flags -band 0x80))`nanswers: $an" + $(if ($an -gt 0 -and ($flags -band 0x80)) { "`nNon-authoritative answer" } else { '' }))
    }
    Add-PvTested $r 'dns_recursion' '(Query refused|REFUSED|Server failed|SERVFAIL|RA\s+: False)'
    if ((Test-Rx $o 'Non-authoritative answer') -or ((Test-Rx $o '^Name:\s+www\.example\.com') -and -not (Test-Rx $o 'refused|REFUSED'))) {
        Add-PvIssue $r 'dns_recursion' @('(Non-authoritative answer|^Name:\s+www\.example\.com|^Address(es)?:\s+\d+\.\d+\.\d+\.\d+$)')
    }
    if ($Script:NsLookup) {
        $o2 = Add-PvStep $r "nslookup -type=txt -class=chaos version.bind $($Svc.host)" ((& $Script:NsLookup '-type=txt' '-class=chaos' 'version.bind' $Svc.host 2>&1 | Out-String))
        Add-PvTested $r 'dns_version' '(REFUSED|refused|NOTIMP|Not implemented|Server failed|can.t find)'
        $v = Get-Rx $o2 'text =\s*"([^"]+)"'
        if ($v -and $v.Groups[1].Value -notmatch '(refused|none|unknown|not)') { Add-PvIssue $r 'dns_version' @('"[^"]*\d[^"]*"', 'text =') $v.Groups[1].Value }
    }
    return $r
}

function New-PvSnmpGet([string]$Community, [int]$ReqId) {
    $oid = [byte[]](0x06,0x08,0x2B,0x06,0x01,0x02,0x01,0x01,0x01,0x00)
    $vb = [byte[]](0x30, ($oid.Length + 2)) + $oid + [byte[]](0x05,0x00)
    $vbl = [byte[]](0x30, $vb.Length) + $vb
    $rid = [BitConverter]::GetBytes([int]$ReqId); [Array]::Reverse($rid)
    $pduBody = [byte[]](0x02,0x04) + $rid + [byte[]](0x02,0x01,0x00,0x02,0x01,0x00) + $vbl
    $pdu = [byte[]](0xA0, $pduBody.Length) + $pduBody
    $cb = [Text.Encoding]::ASCII.GetBytes($Community)
    $msgBody = [byte[]](0x02,0x01,0x00,0x04,$cb.Length) + $cb + $pdu
    return ,([byte[]](0x30, $msgBody.Length) + $msgBody)
}

function Invoke-PvCheckSnmp($Svc) {
    $communities = @('public', 'private', 'community', 'manager', 'admin', 'cisco', 'default', 'snmp', 'monitor', 'read', 'write',
        'secret', 'system', 'test', 'guest', 'router', 'switch', 'network', 'security', 'internal', 'c0nfig', 'ILMI', 'tivoli', 'openview')
    $u = New-Object Net.Sockets.UdpClient
    $found = @{}
    try {
        $u.Connect($Svc.host, 161); $u.Client.ReceiveTimeout = 2500
        $i = 1000
        foreach ($c in $communities) { $p = New-PvSnmpGet $c $i; [void]$u.Send($p, $p.Length); $i++; Start-Sleep -Milliseconds 20 }
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        while ($true) {
            try { $d = $u.Receive([ref]$ep) } catch { break }
            if ($d.Length -lt 10 -or $d[0] -ne 0x30) { continue }
            $pos = 2; if ($d[1] -band 0x80) { $pos = 2 + ($d[1] -band 0x7F) }
            $pos += 3
            if ($d[$pos] -ne 0x04) { continue }
            $cl = $d[$pos + 1]; $comm = [Text.Encoding]::ASCII.GetString($d, $pos + 2, $cl)
            $txt = ConvertTo-PvText $d
            $descr = ''
            $k = $txt.IndexOf([string][char]0x2B + [char]0x06 + [char]0x01 + [char]0x02 + [char]0x01 + [char]0x01 + [char]0x01 + [char]0x00)
            if ($k -ge 0 -and ($k + 9) -lt $d.Length -and $d[$k + 8] -eq 0x04) { $dl = $d[$k + 9]; if ($dl -band 0x80) { $dl = $d[$k + 10]; $k++ }; $descr = $Script:Latin1.GetString($d, $k + 10, [math]::Min($dl, $d.Length - $k - 10)) }
            $found[$comm] = $descr
        }
    } catch { } finally { $u.Close() }
    if (-not $found.Count) { return $null }
    $r = New-PvResult 'snmp' $Svc
    $L = @("Target     : $($Svc.host):161/udp", "Tested     : $($communities.Count) community strings (SNMPv1 GetRequest sysDescr.0)")
    foreach ($k in $found.Keys) { $L += ("Community '{0}' : VALID  sysDescr = {1}" -f $k, ($found[$k] -replace '[\r\n]+', ' ')) }
    [void](Add-PvStep $r "Test-PvSnmp -Target $($Svc.host) -Community $($communities -join ',')" ($L -join "`n"))
    Add-PvIssue $r 'snmp_default' @(": VALID") (($found.Keys) -join ', ')
    return $r
}

# ------------------------------------------------------------------------------------------------ databases / NoSQL / containers / misc
function Invoke-PvCheckMssql($Svc) {
    $r = New-PvResult 'mssql' $Svc
    $resp = Send-PvUdp $Svc.host 1434 ([byte[]](0x02)) 2500
    if ($resp.Length -lt 4) { $r.status = 'N/A'; [void]$r.notes.Add('SQL Browser (UDP 1434) did not respond'); return $r }
    $txt = $Script:Latin1.GetString($resp, 3, $resp.Length - 3)
    $parts = $txt.Split(';'); $L = @("SQL Browser: $($Svc.host):1434/udp")
    for ($i = 0; $i + 1 -lt $parts.Count; $i += 2) { if ($parts[$i]) { $L += ('{0,-13}: {1}' -f $parts[$i], $parts[$i + 1]) } }
    $o = Add-PvStep $r "Get-PvSqlBrowser -Target $($Svc.host)" ($L -join "`n")
    $v = Get-Rx $o '^Version\s+: (\d+)\.(\d+)'
    Add-PvTested $r 'mssql_eol' '^Version\s+:'
    if ($v) {
        Add-PvIssue $r 'mssql_info' @('^(Version|InstanceName|ServerName)\s+:') ((Get-Rx $o '^Version\s+: (.+)$').Groups[1].Value)
        $eol = @{ '9' = '2005'; '10' = '2008/2008 R2'; '11' = '2012'; '12' = '2014'; '13' = '2016' }
        if ($eol.ContainsKey($v.Groups[1].Value)) { Add-PvIssue $r 'mssql_eol' @('^Version\s+:') "SQL Server $($eol[$v.Groups[1].Value])" }
    }
    return $r
}

function Invoke-PvCheckMysql($Svc) {
    $r = New-PvResult 'mysql' $Svc
    $c = Connect-PvTcp $Svc.host ([int]$Svc.port)
    if (-not $c) { $r.error = 'not reachable'; return $r }
    try { $d = Read-PvStream ($c.GetStream()) 3000 300 2048 } finally { $c.Close() }
    if ($d.Length -lt 6) { $r.status = 'N/A'; return $r }
    if ($d[4] -eq 0xFF) { $msg = $Script:Latin1.GetString($d, 7, $d.Length - 7); $o = Add-PvStep $r "Get-PvMysqlGreeting -Target $($Svc.host) -Port $($Svc.port)" "Error    : $msg"; [void]$r.notes.Add('Server restricts remote hosts'); return $r }
    $end = [Array]::IndexOf($d, [byte]0, 5)
    $ver = $Script:Latin1.GetString($d, 5, [math]::Max(0, $end - 5))
    $o = Add-PvStep $r "Get-PvMysqlGreeting -Target $($Svc.host) -Port $($Svc.port)" "Protocol : $($d[4])`nVersion  : $ver"
    Add-PvTested $r 'db_version' '^Version'
    if ($ver -match '\d') { Add-PvIssue $r 'db_version' @('^Version') "MySQL $ver" }
    return $r
}

function Invoke-PvCheckRedis($Svc) {
    $r = New-PvResult 'redis' $Svc
    $o = Add-PvStep $r "Test-PvRedis -Target $($Svc.host) -Port $($Svc.port) -Command 'INFO server'" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('INFO server', 'QUIT') 2000 -NoBanner)
    Add-PvTested $r 'redis_noauth' '(NOAUTH|Authentication required|WRONGPASS|DENIED)'
    if (Test-Rx $o 'redis_version:') { Add-PvIssue $r 'redis_noauth' @('(redis_version:|^os:|redis_mode:)') ((Get-Rx $o 'redis_version:(\S+)').Groups[1].Value) }
    return $r
}

function Invoke-PvCheckMemcached($Svc) {
    $r = New-PvResult 'memcached' $Svc
    $o = Add-PvStep $r "Test-PvMemcached -Target $($Svc.host) -Port $($Svc.port) -Command stats" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('stats', 'quit') 2000 -NoBanner)
    Add-PvTested $r 'memcached_open' '(^ERROR|Connection to)'
    if (Test-Rx $o '^STAT version') { Add-PvIssue $r 'memcached_open' @('^STAT (version|pid|uptime|curr_items)') ((Get-Rx $o 'STAT version (\S+)').Groups[1].Value) }
    return $r
}

function Invoke-PvCheckElastic($Svc) {
    $r = New-PvResult 'elasticsearch' $Svc
    $base = (Get-PvUrl $Svc '').TrimEnd('/')
    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '15', "$base/")
    Add-PvTested $r 'es_noauth' '^HTTP/\S+\s+401'
    if ((Test-Rx $o '"cluster_name"') -and (Test-Rx $o '^HTTP/\S+\s+200')) {
        [void](Invoke-PvCurl $r @('-sk', '-m', '15', "$base/_cat/indices?v"))
        Add-PvIssue $r 'es_noauth' @('("cluster_name"|"number"|^health|HTTP/\S+\s+200)')
    } elseif (-not (Test-Rx $o '^HTTP/\S+\s+401')) { $r.status = 'N/A' }
    return $r
}

function Invoke-PvCheckCouch($Svc) {
    $r = New-PvResult 'couchdb' $Svc
    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '15', (Get-PvUrl $Svc '/_all_dbs'))
    Add-PvTested $r 'couch_open' '(^HTTP/\S+\s+40[13]|unauthorized)'
    if ((Test-Rx $o '^HTTP/\S+\s+200') -and (Test-Rx $o '^\[')) { Add-PvIssue $r 'couch_open' @('(^\[|HTTP/\S+\s+200)') }
    return $r
}

function Invoke-PvCheckContainers($Svc) {
    $r = New-PvResult 'containers' $Svc
    $t = Get-PvTarget $Svc; $p = [int]$Svc.port
    if ($p -in 2375, 2376 -or $Svc.name -eq 'docker') {
        $sch = 'http'; if ($p -eq 2376) { $sch = 'https' }
        $o = Invoke-PvCurl $r @('-sk', '-m', '15', "${sch}://${t}:$p/version")
        Add-PvTested $r 'docker_api' '(HTTPS server|401|403|Forbidden)'
        if ($o -match '"ApiVersion"') { Add-PvIssue $r 'docker_api' @('"ApiVersion"') }
    } elseif ($p -eq 6443) {
        $o = Invoke-PvCurl $r @('-sk', '-m', '15', "https://${t}:$p/version")
        if ($o -match '"gitVersion":\s*"([^"]+)"') { Add-PvIssue $r 'k8s_version' @('"gitVersion"') $Matches[1] }
        $o2 = Invoke-PvCurl $r @('-sk', '-m', '15', "https://${t}:$p/api/v1/namespaces")
        Add-PvTested $r 'k8s_anon' '("code":\s*40[13]|Forbidden|Unauthorized)'
        if ($o2 -match '"kind":\s*"NamespaceList"') { Add-PvIssue $r 'k8s_anon' @('"kind":\s*"NamespaceList"') }
    } elseif ($p -in 10250, 10255) {
        $sch = 'https'; if ($p -eq 10255) { $sch = 'http' }
        $o = Invoke-PvCurl $r @('-sk', '-m', '15', "${sch}://${t}:$p/pods")
        Add-PvTested $r 'kubelet_anon' '(Unauthorized|Forbidden)'
        if ($o -match '"kind":\s*"PodList"') { Add-PvIssue $r 'kubelet_anon' @('"kind":\s*"PodList"') }
    }
    if (-not $r.steps.Count) { $r.status = 'N/A' }
    return $r
}

function Invoke-PvCheckVnc($Svc) {
    $r = New-PvResult 'vnc' $Svc
    $c = Connect-PvTcp $Svc.host ([int]$Svc.port)
    if (-not $c) { $r.error = 'not reachable'; return $r }
    $L = @()
    try {
        $s = $c.GetStream(); $ver = ConvertTo-PvText (Read-PvStream $s 3000 300 64)
        $L += "Protocol version : $($ver.Trim())"
        if ($ver -match '^RFB (\d{3})\.(\d{3})') {
            $minor = [int]$Matches[2]
            [void](Send-PvText $s ($ver.Substring(0, 12)))
            $d = Read-PvStream $s 3000 300 256
            $names = @{ 0 = 'Invalid (0)'; 1 = 'None (1)'; 2 = 'VNC Authentication (2)'; 5 = 'RA2 (5)'; 6 = 'RA2ne (6)'; 16 = 'Tight (16)'; 18 = 'TLS (18)'; 19 = 'VeNCrypt (19)'; 30 = 'Apple ARD (30)' }
            $types = @()
            if ($minor -ge 7 -and $d.Length -ge 1) { for ($i = 1; $i -le $d[0] -and $i -lt $d.Length; $i++) { $n = $names[[int]$d[$i]]; if (-not $n) { $n = "Type $($d[$i])" }; $types += $n } }
            elseif ($d.Length -ge 4) { $v = $d[3]; $n = $names[[int]$v]; if (-not $n) { $n = "Type $v" }; $types += $n }
            $L += "Security types   : $($types -join ', ')"
        }
    } catch { } finally { $c.Close() }
    $o = Add-PvStep $r "Test-PvVnc -Target $($Svc.host) -Port $($Svc.port)" ($L -join "`n")
    if (Test-Rx $o 'None \(1\)') { Add-PvIssue $r 'vnc_noauth' @('None \(1\)') }
    elseif (Test-Rx $o 'Security types') { Add-PvIssue $r 'vnc_exposed' @('Security types') }
    return $r
}

function Invoke-PvCheckWinrm($Svc) {
    $r = New-PvResult 'winrm' $Svc
    $sch = 'http'; if ([int]$Svc.port -eq 5986 -or $Svc.tunnel -eq 'ssl') { $sch = 'https' }
    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '15', '-X', 'POST', '-H', 'Content-Type: application/soap+xml;charset=UTF-8', '-d', '', "${sch}://$(Get-PvTarget $Svc):$($Svc.port)/wsman")
    if (-not (Test-Rx $o 'WWW-Authenticate:\s*(Negotiate|Kerberos|Basic|NTLM)')) { $r.status = 'N/A'; return $r }
    Add-PvTested $r 'winrm_basic' 'WWW-Authenticate:\s*(Negotiate|Kerberos|NTLM)'
    if ($sch -eq 'http') { Add-PvIssue $r 'winrm_http' @('WWW-Authenticate:'); if (Test-Rx $o 'WWW-Authenticate:\s*Basic') { Add-PvIssue $r 'winrm_basic' @('WWW-Authenticate:\s*Basic') } }
    return $r
}

function Invoke-PvCheckVersion($Svc) {
    $r = New-PvResult 'version' $Svc
    $o = Add-PvStep $r "Get-PvBanner -Target $($Svc.host) -Port $($Svc.port)" ("PORT      STATE  SERVICE`n{0,-9} open   {1}`nBanner  : {2}" -f "$($Svc.port)/tcp", $(if ($Svc.name) { $Svc.name } else { 'unknown' }), $Svc.banner)
    Add-PvTested $r 'banner_version' '^Banner'
    if ($Svc.banner -match '\d+\.\d+') { Add-PvIssue $r 'banner_version' @('^Banner') "$($Svc.port)/tcp $($Svc.banner)" }
    else { $r.status = 'N/A' }
    return $r
}

# ------------------------------------------------------------------------------------------------ dispatcher
$Script:VersionCovered = @('ssh', 'http', 'ftp', 'smtp', 'submission', 'mysql', 'ms-sql-s', 'telnet', 'pop3', 'imap')

function Get-PvChecksFor($Svc) {
    $n = $Svc.name; $p = [int]$Svc.port; $list = @()
    if ($Svc.tunnel -eq 'ssl' -and $n -ne 'ms-wbt-server') { $list += 'tls' }
    if ($n -eq 'http' -and $Script:WebExclude -notcontains $p) { $list += 'http', 'cors', 'dirsearch' }
    switch -Regex ($n) {
        '^microsoft-ds$' { $list += 'smb' }
        '^ms-wbt-server$' { $list += 'rdp' }
        '^ssh$' { $list += 'ssh' }
        '^ftp$' { $list += 'ftp' }
        '^(smtp|submission)$' { $list += 'smtp' }
        '^(telnet|pop3|imap)$' { $list += 'cleartext' }
        '^ldap$' { $list += 'ldap' }
        '^ms-sql-s$' { $list += 'mssql' }
        '^mysql$' { $list += 'mysql' }
        '^redis$' { $list += 'redis' }
        '^memcache$' { $list += 'memcached' }
        '^elasticsearch$' { $list += 'elasticsearch' }
        '^couchdb$' { $list += 'couchdb' }
        '^(docker|kubernetes|kubelet)$' { $list += 'containers' }
        '^vnc$' { $list += 'vnc' }
        '^wsmans?$' { $list += 'winrm' }
    }
    if ($p -eq 445 -and $list -notcontains 'smb') { $list += 'smb' }
    if ($p -eq 3389 -and $list -notcontains 'rdp') { $list += 'rdp' }
    if ($Script:VersionCovered -notcontains $n -and $Svc.banner -match '\d+\.\d+') { $list += 'version' }
    return $list
}

function Invoke-PvCheck([string]$Name, $Svc) {
    switch ($Name) {
        'tls' { return Invoke-PvCheckTls $Svc }           'http' { return Invoke-PvCheckHttp $Svc }
        'cors' { return Invoke-PvCheckCors $Svc }         'smb' { return Invoke-PvCheckSmb $Svc }
        'rdp' { return Invoke-PvCheckRdp $Svc }           'ssh' { return Invoke-PvCheckSsh $Svc }
        'ftp' { return Invoke-PvCheckFtp $Svc }           'smtp' { return Invoke-PvCheckSmtp $Svc }
        'cleartext' { return Invoke-PvCheckCleartext $Svc } 'ldap' { return Invoke-PvCheckLdap $Svc }
        'dns' { return Invoke-PvCheckDns $Svc }           'snmp' { return Invoke-PvCheckSnmp $Svc }
        'mssql' { return Invoke-PvCheckMssql $Svc }       'mysql' { return Invoke-PvCheckMysql $Svc }
        'redis' { return Invoke-PvCheckRedis $Svc }       'memcached' { return Invoke-PvCheckMemcached $Svc }
        'elasticsearch' { return Invoke-PvCheckElastic $Svc } 'couchdb' { return Invoke-PvCheckCouch $Svc }
        'containers' { return Invoke-PvCheckContainers $Svc } 'vnc' { return Invoke-PvCheckVnc $Svc }
        'winrm' { return Invoke-PvCheckWinrm $Svc }       'version' { return Invoke-PvCheckVersion $Svc }
        'dirsearch' { return Invoke-PvCheckDirsearch $Svc }
    }
}
