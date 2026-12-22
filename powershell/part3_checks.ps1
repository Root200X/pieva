
# ------------------------------------------------------------------------------------------------ helpers for checks
$Script:Evil = 'evil-pieva.com'
$Script:WebExclude = @(5985, 5986, 47001, 2375, 2376, 10250, 10255, 2379, 6443, 9200, 5984, 3389)

function Get-PvTarget($Svc) { if ($Svc.hostname) { return $Svc.hostname } else { return $Svc.host } }

function Get-PvUrl($Svc, [string]$Path = '/') {
    $scheme = 'http'; if ($Svc.tunnel -eq 'ssl') { $scheme = 'https' }
    $def = 80; if ($scheme -eq 'https') { $def = 443 }
    $portPart = ''; if ([int]$Svc.port -ne $def) { $portPart = ":$($Svc.port)" }
    return "${scheme}://$(Get-PvTarget $Svc)$portPart$Path"
}

function Format-PvArg([string]$a) { if ($a -match '[\s''"&|;<>()]') { return "'" + ($a -replace "'", "''") + "'" } else { return $a } }

function Invoke-PvCurl($R, [string[]]$CArgs, [string]$Suffix = '') {
    $all = @()
    if ($Script:UA) { $all += @('-A', $Script:UA) }
    $all += $CArgs
    $started = Get-PvNow
    if ($Script:Curl) {
        $out = (& $Script:Curl @all 2>&1 | Out-String)
        $disp = $Script:CurlName + ' ' + (($CArgs | ForEach-Object { Format-PvArg $_ }) -join ' ') + $Suffix
    } else {
        $out = Invoke-PvRawHttp $CArgs
        $disp = 'Invoke-PvHttp ' + (($CArgs | ForEach-Object { Format-PvArg $_ }) -join ' ') + $Suffix
    }
    $out = $out -replace "`r", ''
    if ($R) { [void](Add-PvStep $R $disp $out $started) }
    return $out
}

function Invoke-PvRawHttp([string[]]$CArgs) {
    # minimal curl emulation (-X, -H, -i, -D -, -o) for hosts without curl.exe
    $method = 'GET'; $headers = @(); $url = $CArgs[-1]; $headersOnly = $false
    for ($i = 0; $i -lt $CArgs.Count; $i++) {
        switch ($CArgs[$i]) { '-X' { $method = $CArgs[$i + 1] } '-H' { $headers += $CArgs[$i + 1] } '-o' { $headersOnly = $true } }
    }
    if ($url -notmatch '^(https?)://([^/:]+)(?::(\d+))?(/.*)?$') { return '' }
    $tls = $Matches[1] -eq 'https'; $h = $Matches[2]; $port = 80; if ($tls) { $port = 443 }
    if ($Matches[3]) { $port = [int]$Matches[3] }; $path = '/'; if ($Matches[4]) { $path = $Matches[4] }
    $ip = $h; $tmp = $null
    if (-not [Net.IPAddress]::TryParse($h, [ref]$tmp)) { try { $ip = ([Net.Dns]::GetHostAddresses($h) | Select-Object -First 1).ToString() } catch { return '' } }
    $hostHdr = $h; foreach ($x in $headers) { if ($x -match '^Host:\s*(.+)$') { $hostHdr = $Matches[1] } }
    $req = "$method $path HTTP/1.1`r`nHost: $hostHdr`r`nUser-Agent: $($Script:UA)`r`nAccept: */*`r`nConnection: close`r`n"
    foreach ($x in $headers) { if ($x -notmatch '^Host:') { $req += "$x`r`n" } }
    $req += "`r`n"
    $c = Connect-PvTcp $ip $port
    if (-not $c) { return '' }
    try {
        $s = $c.GetStream(); if ($tls) { $s = Open-PvTls $c $h }
        [void](Send-PvText $s $req)
        $text = ConvertTo-PvText (Read-PvStream $s 8000 1500 262144)
        if ($headersOnly) { $text = ($text -split "`r`n`r`n", 2)[0] + "`r`n" }
        return $text
    } catch { return '' } finally { $c.Close() }
}

function Limit-PvLastStep($R, [int]$Keep = 25) {
    $st = $R.steps[$R.steps.Count - 1]
    $lines = $st.output -split "`n"
    if ($lines.Count -gt $Keep) {
        $st.output = ($lines[0..($Keep - 1)] -join "`n")
        $st.cmd = $st.cmd + " | Select-Object -First $Keep"
    }
}

function Invoke-PvTranscript([string]$Ip, [int]$Port, [string[]]$Send, [int]$WaitMs = 1500, [switch]$NoBanner) {
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return "Connection to ${Ip}:$Port failed" }
    $sb = New-Object Text.StringBuilder
    try {
        $s = $c.GetStream()
        if (-not $NoBanner) { [void]$sb.Append((ConvertTo-PvText (Read-PvStream $s $WaitMs 400 8192))) }
        foreach ($line in $Send) {
            $shown = $line; if ($line -like 'PASS *') { $shown = 'PASS pieva@example.com' }
            [void]$sb.Append("> $shown`n")
            if (-not (Send-PvText $s "$line`r`n")) { break }
            [void]$sb.Append((ConvertTo-PvText (Read-PvStream $s $WaitMs 400 65536)))
        }
    } catch { } finally { $c.Close() }
    return ($sb.ToString() -replace "`r", '')
}

# ------------------------------------------------------------------------------------------------ TLS
function Test-PvTlsVersionRaw([string]$Ip, [int]$Port, [string]$Sni, [int]$Minor) {
    # Raw ClientHello for SSLv3 (0)/TLS1.0 (1)/TLS1.1 (2): independent of what the scanning OS allows.
    $ciphers = [byte[]](0xC0,0x14,0xC0,0x13,0xC0,0x0A,0xC0,0x09,0x00,0x39,0x00,0x33,0x00,0x35,0x00,0x2F,0x00,0x0A,0x00,0x16,0x00,0x05,0x00,0x04,0xC0,0x12,0xC0,0x08,0x00,0x15,0x00,0x09,0x00,0xFF)
    $ext = New-Object Collections.Generic.List[byte]
    $isName = $Sni -and -not ($Sni -match '^\d+\.\d+\.\d+\.\d+$')
    if ($isName) {
        $nb = [Text.Encoding]::ASCII.GetBytes($Sni); $l = $nb.Length
        $ext.AddRange([byte[]](0x00,0x00,[byte](($l + 5) -shr 8),[byte](($l + 5) -band 0xFF),[byte](($l + 3) -shr 8),[byte](($l + 3) -band 0xFF),0x00,[byte]($l -shr 8),[byte]($l -band 0xFF))); $ext.AddRange($nb)
    }
    $ext.AddRange([byte[]](0x00,0x0A,0x00,0x08,0x00,0x06,0x00,0x17,0x00,0x18,0x00,0x19))   # supported_groups
    $ext.AddRange([byte[]](0x00,0x0B,0x00,0x02,0x01,0x00))                                 # ec_point_formats
    $rnd = New-Object byte[] 32; (New-Object Random).NextBytes($rnd)
    $body = New-Object Collections.Generic.List[byte]
    $body.AddRange([byte[]](0x03,[byte]$Minor)); $body.AddRange($rnd); $body.Add(0x00)
    $body.AddRange([byte[]]([byte]($ciphers.Length -shr 8),[byte]($ciphers.Length -band 0xFF))); $body.AddRange($ciphers)
    $body.AddRange([byte[]](0x01,0x00))
    if ($Minor -ge 1) { $body.AddRange([byte[]]([byte]($ext.Count -shr 8),[byte]($ext.Count -band 0xFF))); $body.AddRange($ext) }
    $hs = New-Object Collections.Generic.List[byte]
    $hs.AddRange([byte[]](0x01,0x00,[byte]($body.Count -shr 8),[byte]($body.Count -band 0xFF))); $hs.AddRange($body)
    $rec = [byte[]](0x16,0x03,[byte]$Minor,[byte]($hs.Count -shr 8),[byte]($hs.Count -band 0xFF)) + $hs.ToArray()
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return 'connection failed' }
    try {
        $st = $c.GetStream(); [void](Send-PvBytes $st $rec); $d = Read-PvStream $st 4000 300 4096
        if ($d.Length -ge 11 -and $d[0] -eq 0x16 -and $d[5] -eq 0x02) {
            if ($d[9] -eq 3 -and $d[10] -eq $Minor) { return 'enabled' } else { return 'not offered' }
        }
        if ($d.Length -ge 7 -and $d[0] -eq 0x15) { return 'not offered' }
        return 'not offered'
    } catch { return 'not offered' } finally { $c.Close() }
}

function Get-PvTlsReport([string]$Ip, [int]$Port, [string]$Sni) {
    $L = New-Object Collections.Generic.List[string]
    $L.Add(('{0,-18}: {1}:{2}  (SNI {3})' -f 'Target', $Ip, $Port, $Sni))
    $labels = [ordered]@{ Ssl3 = 'SSLv3'; Tls = 'TLSv1.0'; Tls11 = 'TLSv1.1'; Tls12 = 'TLSv1.2'; Tls13 = 'TLSv1.3' }
    $cert = $null; $neg = ''
    $rawMinor = @{ Ssl3 = 0; Tls = 1; Tls11 = 2 }
    foreach ($k in $labels.Keys) {
        if ($rawMinor.ContainsKey($k)) { $L.Add(('{0,-18}: {1}' -f $labels[$k], (Test-PvTlsVersionRaw $Ip $Port $Sni $rawMinor[$k]))); continue }
        if (-not $Script:TlsProtos.Contains($k)) { $L.Add(('{0,-18}: not testable on this host' -f $labels[$k])); continue }
        $c = Connect-PvTcp $Ip $Port
        if (-not $c) { $L.Add(('{0,-18}: connection failed' -f $labels[$k])); continue }
        try {
            $s = Open-PvTls $c $Sni $Script:TlsProtos[$k]
            $L.Add(('{0,-18}: enabled' -f $labels[$k]))
            if ($s.RemoteCertificate) { $cert = $s.RemoteCertificate }
            $neg = '{0} / {1} {2} bits / {3}' -f $s.SslProtocol, $s.CipherAlgorithm, $s.CipherStrength, $s.KeyExchangeAlgorithm
            $s.Dispose()
        } catch { $L.Add(('{0,-18}: not offered' -f $labels[$k])) } finally { $c.Close() }
    }
    if ($neg) { $L.Add(('{0,-18}: {1}' -f 'Negotiated', $neg)) }
    if ($cert) {
        $c2 = New-Object Security.Cryptography.X509Certificates.X509Certificate2($cert)
        $san = ($c2.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }) -join ', '
        $san = $san -replace 'DNS Name=', 'DNS:' -replace 'IP Address=', 'IP:'
        $ks = ''; $alg = $c2.PublicKey.Oid.FriendlyName
        if ($alg -match 'RSA') {
            try { $ks = "RSA $($c2.PublicKey.GetRSAPublicKey().KeySize) bits" } catch { }
            if ($ks -notmatch '\d') { try { $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c2); $ks = "RSA $($rsa.KeySize) bits" } catch { } }
            if ($ks -notmatch '\d') { $len = $c2.PublicKey.EncodedKeyValue.RawData.Length; $ks = "RSA $(@(1024, 2048, 3072, 4096) | Sort-Object { [math]::Abs($_ / 8 + 14 - $len) } | Select-Object -First 1) bits" }
        } else {
            try { $ks = "EC $($c2.PublicKey.GetECDsaPublicKey().KeySize) bits" } catch { }
            if ($ks -notmatch '\d') { try { $ec = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c2); $ks = "EC $($ec.KeySize) bits" } catch { } }
        }
        $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $ok = $false; try { $ok = $chain.Build($c2) } catch { }
        $why = (@($chain.ChainStatus) | ForEach-Object { $_.Status }) -join ', '
        $L.Add(('{0,-18}: {1}' -f 'Subject', $c2.Subject))
        $L.Add(('{0,-18}: {1}' -f 'Issuer', $c2.Issuer))
        $L.Add(('{0,-18}: {1}' -f 'SAN', $(if ($san) { $san } else { '-' })))
        $L.Add(('{0,-18}: {1}' -f 'Not valid before', $c2.NotBefore.ToString('yyyy-MM-dd HH:mm:ss')))
        $L.Add(('{0,-18}: {1}' -f 'Not valid after', $c2.NotAfter.ToString('yyyy-MM-dd HH:mm:ss')))
        $L.Add(('{0,-18}: {1}' -f 'Key', $ks))
        $L.Add(('{0,-18}: {1}' -f 'Signature', $c2.SignatureAlgorithm.FriendlyName))
        $L.Add(('{0,-18}: {1}{2}' -f 'Chain trusted', $ok, $(if (-not $ok -and $why) { " ($why)" } else { '' })))
    }
    return ($L -join "`n")
}

function Test-PvNameMatch([string]$Name, [string]$Pattern) {
    $n = $Name.ToLower().TrimEnd('.'); $p = $Pattern.ToLower().TrimEnd('.')
    if ($p.StartsWith('*.')) { return ($n.EndsWith($p.Substring(1)) -and ($n.Split('.').Count -eq $p.Split('.').Count)) }
    return $n -eq $p
}

function Invoke-PvCheckTls($Svc) {
    $r = New-PvResult 'tls' $Svc
    $sni = Get-PvTarget $Svc
    $out = Add-PvStep $r "Test-PvTls -Target $sni -Port $($Svc.port)" (Get-PvTlsReport $Svc.host ([int]$Svc.port) $sni)
    if (-not (Test-Rx $out ':\s+enabled')) { $r.status = 'N/A'; [void]$r.notes.Add('No TLS handshake possible'); return $r }
    Add-PvTested $r 'tls_deprecated' '^(SSLv3|TLSv1\.0|TLSv1\.1)\s+: not offered'
    $bad = @(Get-RxAll $out '^(SSLv3|TLSv1\.0|TLSv1\.1)\s+: enabled' | ForEach-Object { $_.Groups[1].Value })
    if ($bad.Count) { Add-PvIssue $r 'tls_deprecated' @($bad | ForEach-Object { '^' + [regex]::Escape($_) + '\s+: enabled' }) ($bad -join ', ') }
    $neg = Get-Rx $out '^Negotiated\s+: (.+)$'
    if ($neg -and ($neg.Groups[1].Value -match '(Rc4|TripleDes|\bDes\b|Null)' -or (($neg.Groups[1].Value -match ' (\d+) bits') -and [int]$Matches[1] -lt 128 -and [int]$Matches[1] -gt 0))) {
        Add-PvIssue $r 'tls_weak_ciphers' @('^Negotiated') $neg.Groups[1].Value
    }
    if (Test-Rx $out '^Key\s+:') {
        Add-PvTested $r 'tls_weak_key' '^Key\s+:', '^Signature\s+:'
        $k = Get-Rx $out '^Key\s+: (RSA|EC) (\d+) bits'
        if ($k -and (($k.Groups[1].Value -eq 'RSA' -and [int]$k.Groups[2].Value -lt 2048) -or ($k.Groups[1].Value -eq 'EC' -and [int]$k.Groups[2].Value -lt 224))) {
            Add-PvIssue $r 'tls_weak_key' @('^Key\s+:') "$($k.Groups[1].Value) $($k.Groups[2].Value) bits"
        }
        $sig = Get-Rx $out '^Signature\s+: (.+)$'
        if ($sig -and $sig.Groups[1].Value -match '(md5|sha1)') { Add-PvIssue $r 'tls_weak_key' @('^Signature\s+:') $sig.Groups[1].Value }
        $na = Get-Rx $out '^Not valid after\s+: (.+)$'
        if ($na) {
            $exp = [datetime]::ParseExact($na.Groups[1].Value.Trim(), 'yyyy-MM-dd HH:mm:ss', $null)
            Add-PvTested $r 'tls_expired' '^Not valid (before|after)\s+:'
            if ($exp -lt (Get-Date)) { Add-PvIssue $r 'tls_expired' @('^Not valid after') ('Expired on ' + $exp.ToString('yyyy-MM-dd')) }
            elseif (($exp - (Get-Date)).TotalDays -le 30) { Add-PvIssue $r 'tls_expiring' @('^Not valid after') ('Expires on ' + $exp.ToString('yyyy-MM-dd')) }
            else { Add-PvTested $r 'tls_expiring' '^Not valid after' }
        }
        $subj = (Get-Rx $out '^Subject\s+: (.*)$').Groups[1].Value.Trim()
        $iss = (Get-Rx $out '^Issuer\s+: (.*)$').Groups[1].Value.Trim()
        Add-PvTested $r 'tls_untrusted' '^Chain trusted\s+: True'
        if ($subj -and $subj -eq $iss) { Add-PvIssue $r 'tls_untrusted' @('^Subject\s+:', '^Issuer\s+:') 'Self-signed certificate' }
        $ct = Get-Rx $out '^Chain trusted\s+: False(.*)$'
        if ($ct) { Add-PvIssue $r 'tls_untrusted' @('^Chain trusted\s+: False') ('Chain not trusted' + $ct.Groups[1].Value) }
        if ($Svc.hostname) {
            Add-PvTested $r 'tls_mismatch' '^Subject\s+:', '^SAN\s+:'
            $names = @(Get-RxAll $out 'DNS:([^,\s]+)' | ForEach-Object { $_.Groups[1].Value })
            $cn = Get-Rx $subj 'CN=([^,]+)'; if ($cn) { $names += $cn.Groups[1].Value }
            if ($names.Count -and -not ($names | Where-Object { Test-PvNameMatch $Svc.hostname $_ })) {
                Add-PvIssue $r 'tls_mismatch' @('^Subject\s+:', '^SAN\s+:') "$($Svc.hostname) not in $($names -join ', ')"
            }
        }
    }
    return $r
}

# ------------------------------------------------------------------------------------------------ HTTP / CORS
function Invoke-PvCheckHttp($Svc) {
    $r = New-PvResult 'http' $Svc
    $url = Get-PvUrl $Svc
    $h = Invoke-PvCurl $r @('-sk', '-m', '20', '-L', '--max-redirs', '3', '-D', '-', '-o', $Script:NullDev, $url)
    if (-not (Test-Rx $h '^HTTP/')) { $r.error = 'No HTTP response'; return $r }
    $blocks = @([regex]::Split($h, '(?m)(?=^HTTP/\S+\s+\d{3})') | Where-Object { $_ -match '^HTTP/' })
    $final = $blocks[-1]; $lower = "`n" + $final.ToLower()
    $https = $url.StartsWith('https')
    Add-PvTested $r 'http_server_version' '^Server:'
    Add-PvTested $r 'http_sec_headers' '^(content-security-policy|x-content-type-options|referrer-policy):'
    Add-PvTested $r 'http_clickjacking' '^x-frame-options:|frame-ancestors'
    if ($https) { Add-PvTested $r 'http_hsts' '^strict-transport-security:' }
    if (Test-Rx $h '^set-cookie:') { Add-PvTested $r 'http_cookie_flags' '^set-cookie:.*(httponly|samesite|secure)' }
    $leaks = @(Get-RxAll $h '^(Server|X-Powered-By|X-AspNet-Version|X-AspNetMvc-Version):\s*(.+)$' |
        Where-Object { $_.Groups[2].Value -match '\d' } | ForEach-Object { "$($_.Groups[1].Value): $($_.Groups[2].Value.Trim())" } | Sort-Object -Unique)
    if ($leaks.Count) { Add-PvIssue $r 'http_server_version' @('^(Server|X-Powered-By|X-AspNet(Mvc)?-Version):.*\d') ($leaks -join '; ') }
    $missing = @('content-security-policy', 'x-content-type-options', 'referrer-policy' | Where-Object { $lower -notmatch "`n$($_):" })
    if ($missing.Count) { Add-PvIssue $r 'http_sec_headers' @('^HTTP/\S+\s+\d{3}') ('Missing: ' + ($missing -join ', ')) }
    if ($lower -notmatch "`nx-frame-options:" -and $lower -notmatch 'frame-ancestors') { Add-PvIssue $r 'http_clickjacking' @('^HTTP/\S+\s+\d{3}') }
    if ($https -and $lower -notmatch "`nstrict-transport-security:") { Add-PvIssue $r 'http_hsts' @('^HTTP/\S+\s+\d{3}') }
    $bad = @()
    foreach ($m in (Get-RxAll $h '^set-cookie:\s*(.+)$')) {
        $c = $m.Groups[1].Value.ToLower(); $miss = @()
        foreach ($f in @('httponly', 'samesite')) { if ($c -notmatch $f) { $miss += $f } }
        if ($https -and $c -notmatch 'secure') { $miss += 'secure' }
        if ($miss.Count) { $bad += ('{0} (no {1})' -f ($m.Groups[1].Value -split '=')[0], ($miss -join ', ')) }
    }
    if ($bad.Count) { Add-PvIssue $r 'http_cookie_flags' @('^set-cookie:') ($bad -join '; ') }

    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '20', '-H', "Host: $($Script:Evil)", $url)
    Add-PvTested $r 'http_host_injection' '^HTTP/\S+\s+\d{3}', '^location:'
    if ((Test-Rx $o ('^location:\s*\S*' + [regex]::Escape($Script:Evil))) -or (Test-Rx $o ('(href|src|action)=["'']?https?://' + [regex]::Escape($Script:Evil)))) {
        Add-PvIssue $r 'http_host_injection' @([regex]::Escape($Script:Evil))
    }
    Limit-PvLastStep $r 20

    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '20', '-X', 'TRACE', '-H', 'X-PieVa-Trace: probe', $url)
    Add-PvTested $r 'http_trace' '^HTTP/\S+\s+(400|403|404|405|501)'
    if ((Test-Rx $o '^HTTP/\S+\s+200') -and (Test-Rx $o '^TRACE /') -and (Test-Rx $o 'x-pieva-trace:\s*probe')) {
        Add-PvIssue $r 'http_trace' @('(^TRACE /|^X-PieVa-Trace)')
    }
    Limit-PvLastStep $r 20

    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '20', '-X', 'OPTIONS', $url)
    Add-PvTested $r 'http_methods' '^(Allow|Public):'
    $allow = Get-Rx $o '^(Allow|Public|Access-Control-Allow-Methods):\s*(.+)$'
    if ($allow -and $allow.Groups[2].Value -match '\b(PUT|DELETE|PROPFIND|MKCOL|MOVE|COPY)\b') {
        Add-PvIssue $r 'http_methods' @('^(Allow|Public|Access-Control-Allow-Methods):') $allow.Groups[2].Value.Trim()
    }
    Limit-PvLastStep $r 20

    $body = Invoke-PvCurl $null @('-sk', '-m', '20', '-L', '--max-redirs', '3', $url)
    $hits = @($body -split "`n" | Where-Object { $_ -match '(<title>Index of|Directory Listing For|\[To Parent Directory\]|type=["'']?password)' } |
        ForEach-Object { $t = $_.Trim(); if ($t.Length -gt 200) { $t.Substring(0, 200) } else { $t } } | Select-Object -First 15)
    if ($hits.Count) {
        [void](Add-PvStep $r "$($Script:CurlName) -sk -L $url | Select-String -Pattern 'Index of','Parent Directory','type=.?password'" ($hits -join "`n"))
        if ($hits | Where-Object { $_ -match 'Index of|Directory Listing|Parent Directory' }) { Add-PvIssue $r 'http_dirlisting' @('(Index of|Directory Listing|Parent Directory)') }
        if (-not $https -and ($hits | Where-Object { $_ -match 'password' })) { Add-PvIssue $r 'http_cleartext_login' @('type=["'']?password') }
    }
    return $r
}

function Invoke-PvCheckCors($Svc) {
    $r = New-PvResult 'cors' $Svc
    $url = Get-PvUrl $Svc
    $o = Invoke-PvCurl $r @('-sk', '-m', '20', '-D', '-', '-o', $Script:NullDev, '-H', "Origin: https://$($Script:Evil)", $url)
    if (-not (Test-Rx $o '^HTTP/')) { $r.error = 'No HTTP response'; return $r }
    Add-PvTested $r 'cors_reflect_cred' '^access-control-allow-origin:'
    Add-PvTested $r 'cors_reflect' '^access-control-allow-origin:'
    if (Test-Rx $o ('^access-control-allow-origin:\s*https://' + [regex]::Escape($Script:Evil))) {
        if (Test-Rx $o '^access-control-allow-credentials:\s*true') {
            Add-PvIssue $r 'cors_reflect_cred' @('^access-control-allow-(origin|credentials):')
            $keep = New-PvList; foreach ($t in $r.tests) { if ($t.issue.key -ne 'cors_reflect') { [void]$keep.Add($t) } }; $r.tests = $keep
        } else { Add-PvIssue $r 'cors_reflect' @('^access-control-allow-origin:') }
    }
    $o2 = Invoke-PvCurl $r @('-sk', '-m', '20', '-D', '-', '-o', $Script:NullDev, '-H', 'Origin: null', $url)
    Add-PvTested $r 'cors_null' '^access-control-allow-origin:'
    if (Test-Rx $o2 '^access-control-allow-origin:\s*null') { Add-PvIssue $r 'cors_null' @('^access-control-allow-origin:\s*null') }
    return $r
}

# ------------------------------------------------------------------------------------------------ SMB / RDP / SSH (raw protocol)
function Get-PvSmbReport([string]$Ip, [int]$Port) {
    $L = New-Object Collections.Generic.List[string]
    $L.Add(('{0,-22}: {1}:{2}' -f 'Target', $Ip, $Port))
    $smb1 = [byte[]](0x00,0x00,0x00,0x2F,0xFF,0x53,0x4D,0x42,0x72,0,0,0,0,0x18,0x01,0xC8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x2F,0x4B,0,0,0,0,0x00,0x0C,0x00,0x02) +
        [Text.Encoding]::ASCII.GetBytes('NT LM 0.12') + [byte[]](0x00)
    $v1 = 'disabled'
    $c = Connect-PvTcp $Ip $Port
    if ($c) {
        try {
            $s = $c.GetStream(); [void](Send-PvBytes $s $smb1); $resp = Read-PvStream $s 3000 300 4096
            if ($resp.Length -ge 39 -and $resp[4] -eq 0xFF -and $resp[5] -eq 0x53 -and $resp[8] -eq 0x72 -and [BitConverter]::ToUInt32($resp, 9) -eq 0 -and [BitConverter]::ToUInt16($resp, 37) -ne 0xFFFF) { $v1 = 'enabled' }
        } catch { } finally { $c.Close() }
    } else { return $null }
    $L.Add(('{0,-22}: {1}' -f 'SMBv1 (NT LM 0.12)', $v1))
    $hdr = [byte[]](0xFE,0x53,0x4D,0x42,0x40,0x00,0x00,0x00,0,0,0,0,0x00,0x00,0x01,0x00) + (New-Object byte[] 48)
    $guid = [Guid]::NewGuid().ToByteArray()
    $body = [byte[]](0x24,0x00,0x04,0x00,0x01,0x00,0x00,0x00,0,0,0,0) + $guid + (New-Object byte[] 8) + [byte[]](0x02,0x02,0x10,0x02,0x00,0x03,0x02,0x03)
    $pkt = [byte[]](0x00,0x00,0x00,[byte]($hdr.Length + $body.Length)) + $hdr + $body
    $c = Connect-PvTcp $Ip $Port
    if ($c) {
        try {
            $s = $c.GetStream(); [void](Send-PvBytes $s $pkt); $resp = Read-PvStream $s 3000 300 4096
            if ($resp.Length -ge 74 -and $resp[4] -eq 0xFE -and $resp[5] -eq 0x53) {
                $sec = [BitConverter]::ToUInt16($resp, 70); $dia = [BitConverter]::ToUInt16($resp, 72)
                $dn = @{ 0x0202 = '2.0.2'; 0x0210 = '2.1'; 0x0300 = '3.0'; 0x0302 = '3.0.2'; 0x0311 = '3.1.1'; 0x02FF = '2.x (wildcard)' }[[int]$dia]
                if (-not $dn) { $dn = '0x{0:X4}' -f $dia }
                $L.Add(('{0,-22}: {1}' -f 'SMB2/3 dialect', $dn))
                $L.Add(('{0,-22}: 0x{1:X2}' -f 'Security mode', $sec))
                if ($sec -band 0x2) { $L.Add(('{0,-22}: {1}' -f 'Message signing', 'enabled and required')) }
                elseif ($sec -band 0x1) { $L.Add(('{0,-22}: {1}' -f 'Message signing', 'enabled but not required')) }
                else { $L.Add(('{0,-22}: {1}' -f 'Message signing', 'disabled')) }
            } else { $L.Add(('{0,-22}: {1}' -f 'SMB2/3', 'no negotiate response')) }
        } catch { } finally { $c.Close() }
    }
    return ($L -join "`n")
}

function Invoke-PvCheckSmb($Svc) {
    $r = New-PvResult 'smb' $Svc
    $rep = Get-PvSmbReport $Svc.host ([int]$Svc.port)
    if (-not $rep) { $r.error = 'SMB port not reachable'; return $r }
    $out = Add-PvStep $r "Test-PvSmb -Target $($Svc.host) -Port $($Svc.port)" $rep
    Add-PvTested $r 'smb_v1' '^SMBv1 \(NT LM 0\.12\)\s+: disabled'
    Add-PvTested $r 'smb_signing' '^Message signing\s+: enabled and required'
    if (Test-Rx $out '^SMBv1 \(NT LM 0\.12\)\s+: enabled') { Add-PvIssue $r 'smb_v1' @('^SMBv1 \(NT LM 0\.12\)\s+: enabled') }
    if (Test-Rx $out '^Message signing\s+: (enabled but not required|disabled)') { Add-PvIssue $r 'smb_signing' @('^Message signing\s+: (enabled but not required|disabled)') }
    return $r
}

function Get-PvRdpProbe([string]$Ip, [int]$Port, [int]$Req) {
    $pkt = [byte[]](0x03,0x00,0x00,0x13,0x0E,0xE0,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x08,0x00,[byte]$Req,0x00,0x00,0x00)
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return 'connection failed' }
    try {
        $s = $c.GetStream(); [void](Send-PvBytes $s $pkt); $resp = Read-PvStream $s 4000 300 1024
        if ($resp.Length -lt 11) { return 'no response' }
        if ($resp.Length -lt 19) { return 'accepted (legacy server, no negotiation)' }
        $type = $resp[11]; $val = [BitConverter]::ToUInt32($resp, 15)
        $sel = @{ 0 = 'PROTOCOL_RDP'; 1 = 'PROTOCOL_SSL'; 2 = 'PROTOCOL_HYBRID'; 8 = 'PROTOCOL_HYBRID_EX' }
        $fail = @{ 1 = 'SSL_REQUIRED_BY_SERVER'; 2 = 'SSL_NOT_ALLOWED_BY_SERVER'; 3 = 'SSL_CERT_NOT_ON_SERVER'; 4 = 'INCONSISTENT_FLAGS'; 5 = 'HYBRID_REQUIRED_BY_SERVER'; 6 = 'SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER' }
        if ($type -eq 0x02) {
            $n = $sel[[int]$val]; if (-not $n) { $n = "0x{0:X}" -f $val }
            if ($Req -eq 3) { return "selected $n" } elseif ([int]$val -eq $Req) { return "accepted ($n)" } else { return "server selected $n" }
        }
        if ($type -eq 0x03) { $n = $fail[[int]$val]; if (-not $n) { $n = "0x{0:X}" -f $val }; return "refused ($n)" }
        return 'unexpected response'
    } catch { return 'error' } finally { $c.Close() }
}

function Invoke-PvCheckRdp($Svc) {
    $r = New-PvResult 'rdp' $Svc
    $L = @(('{0,-30}: {1}:{2}' -f 'Target', $Svc.host, $Svc.port),
        ('{0,-30}: {1}' -f 'Standard RDP Security (0x00)', (Get-PvRdpProbe $Svc.host ([int]$Svc.port) 0)),
        ('{0,-30}: {1}' -f 'TLS without CredSSP (0x01)', (Get-PvRdpProbe $Svc.host ([int]$Svc.port) 1)),
        ('{0,-30}: {1}' -f 'CredSSP / NLA (0x03)', (Get-PvRdpProbe $Svc.host ([int]$Svc.port) 3)))
    $out = Add-PvStep $r "Test-PvRdp -Target $($Svc.host) -Port $($Svc.port)" ($L -join "`n")
    if (Test-Rx $out '0x00\)\s+: connection failed') { $r.error = 'RDP not reachable'; return $r }
    Add-PvTested $r 'rdp_nla' '(HYBRID_REQUIRED_BY_SERVER|SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER)'
    if (Test-Rx $out '^(Standard RDP Security|TLS without CredSSP).*: accepted') { Add-PvIssue $r 'rdp_nla' @('^(Standard RDP Security|TLS without CredSSP).*: accepted') }
    return $r
}

$Script:WeakSsh = '(diffie-hellman-group1-|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|gss-.*sha1|^ssh-dss$|^ssh-rsa$|arcfour|3des|blowfish|cast128|-cbc|hmac-md5|^hmac-sha1(-96)?$|umac-64@|hmac-ripemd|rijndael)'

function Get-PvSshReport([string]$Ip, [int]$Port) {
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return $null }
    try {
        $s = $c.GetStream()
        $raw = Read-PvStream $s 3000 500 4096
        $text = ConvertTo-PvText $raw
        $bm = Get-Rx $text '^(SSH-[^\r\n]+)'
        if (-not $bm) { return "Banner        : (none)`n" + $text }
        $banner = $bm.Groups[1].Value
        [void](Send-PvText $s "SSH-2.0-PieVa_VA`r`n")
        $nl = $text.IndexOf("`n", $bm.Index) + 1
        $rest = New-Object Collections.Generic.List[byte]
        if ($nl -gt 0 -and $nl -lt $raw.Length) { $rest.AddRange([byte[]]$raw[$nl..($raw.Length - 1)]) }
        if ($rest.Count -lt 6) { $rest.AddRange([byte[]](Read-PvStream $s 3000 500 65536)) }
        $d = $rest.ToArray()
        $L = New-Object Collections.Generic.List[string]
        $L.Add("Banner        : $banner")
        if ($d.Length -lt 22 -or $d[5] -ne 20) { $L.Add('KEXINIT       : not received'); return ($L -join "`n") }
        $pos = 6 + 16
        $labels = @('kex', 'key', 'enc', 'enc_s2c', 'mac', 'mac_s2c')
        $lists = @{}
        for ($i = 0; $i -lt 6; $i++) {
            $len = ([int]$d[$pos] -shl 24) -bor ([int]$d[$pos + 1] -shl 16) -bor ([int]$d[$pos + 2] -shl 8) -bor [int]$d[$pos + 3]
            $pos += 4
            $lists[$labels[$i]] = $Script:Latin1.GetString($d, $pos, $len) -split ','
            $pos += $len
        }
        foreach ($t in @('kex', 'key', 'enc', 'mac')) {
            foreach ($a in $lists[$t]) {
                if (-not $a) { continue }
                $tag = ''; if ($a -match $Script:WeakSsh -and $a -notmatch '^(kex-strict|ext-info)') { $tag = '-- [weak]' }
                $L.Add(('({0}) {1,-44} {2}' -f $t, $a, $tag).TrimEnd())
            }
        }
        $strict = 'no'; if ($lists['kex'] -contains 'kex-strict-s-v00@openssh.com') { $strict = 'yes' }
        $L.Add("Strict KEX (Terrapin countermeasure): $strict")
        return ($L -join "`n")
    } catch { return $null } finally { $c.Close() }
}

function Invoke-PvCheckSsh($Svc) {
    $r = New-PvResult 'ssh' $Svc
    $rep = Get-PvSshReport $Svc.host ([int]$Svc.port)
    if (-not $rep) { $r.error = 'SSH not reachable'; return $r }
    $out = Add-PvStep $r "Test-PvSsh -Target $(Get-PvTarget $Svc) -Port $($Svc.port)" $rep
    if (Test-Rx $out '^\((kex|key|enc|mac)\) ') {
        Add-PvTested $r 'ssh_weak_algos' '^\((kex|key|enc|mac)\) '
        Add-PvTested $r 'ssh_terrapin' '^Strict KEX.*: yes'
        $weak = @(Get-RxAll $out '^\(\w+\) (\S+)\s+-- \[weak\]' | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        if ($weak.Count) { Add-PvIssue $r 'ssh_weak_algos' @('-- \[weak\]') ($weak -join ', ') }
        if ((Test-Rx $out '(chacha20-poly1305@openssh\.com|-etm@openssh\.com)') -and (Test-Rx $out '^Strict KEX.*: no')) {
            Add-PvIssue $r 'ssh_terrapin' @('(chacha20-poly1305@openssh\.com|-etm@openssh\.com)', '^Strict KEX.*: no')
        }
    }
    Add-PvTested $r 'ssh_banner' '^Banner'
    $b = Get-Rx $out '^Banner\s+: SSH-\d\.\d+-(.+)$'
    if ($b -and $b.Groups[1].Value -match '\d') { Add-PvIssue $r 'ssh_banner' @('^Banner') $b.Groups[1].Value.Trim() }
    return $r
}
