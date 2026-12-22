
# ------------------------------------------------------------------------------------------------ content discovery (dirsearch-style) + directory listing
$Script:WebWordlist = @(
    'admin/', 'administrator/', 'admin.php', 'admin/login', 'login', 'login.php', 'login.aspx', 'portal/', 'dashboard/', 'console/',
    'manager/html', 'phpmyadmin/', 'pma/', 'adminer.php', 'wp-admin/', 'wp-login.php', 'wp-content/', 'wp-includes/', 'wp-json/',
    'backup/', 'backups/', 'bak/', 'old/', 'temp/', 'tmp/', 'test/', 'tests/', 'dev/', 'staging/', 'demo/', 'files/', 'upload/', 'uploads/',
    'images/', 'img/', 'css/', 'js/', 'static/', 'assets/', 'media/', 'docs/', 'doc/', 'documents/', 'download/', 'downloads/', 'data/',
    'db/', 'database/', 'sql/', 'logs/', 'log/', 'private/', 'secret/', 'storage/', 'vendor/', 'node_modules/', 'include/', 'includes/',
    'lib/', 'cgi-bin/', 'scripts/', 'config/', 'conf/', 'settings/', 'api/', 'api/v1/', 'api/v2/', 'swagger/', 'swagger-ui.html',
    'swagger-ui/', 'swagger.json', 'openapi.json', 'api-docs', 'v2/api-docs', 'v3/api-docs', 'graphql', 'actuator', 'actuator/health',
    'actuator/env', 'actuator/heapdump', 'metrics', 'health', 'status', 'server-status', 'server-info', 'phpinfo.php', 'info.php',
    'test.php', 'debug/', 'trace.axd', 'elmah.axd', 'web.config', 'web.config.bak', '.htaccess', '.htpasswd', '.env', '.env.bak',
    '.git/', '.git/config', '.git/HEAD', '.svn/', '.svn/entries', '.hg/', '.DS_Store', '.bash_history', '.ssh/', 'id_rsa',
    'backup.zip', 'backup.tar.gz', 'backup.sql', 'db.sql', 'dump.sql', 'database.sql', 'site.zip', 'www.zip', 'web.zip',
    'index.php.bak', 'index.bak', 'config.php.bak', 'config.bak', 'config.json', 'config.yml', 'settings.py', 'composer.json',
    'package.json', 'robots.txt', 'sitemap.xml', 'crossdomain.xml', 'clientaccesspolicy.xml', '.well-known/security.txt',
    'jenkins/', 'script', 'jmx-console/', 'web-console/', 'invoker/', 'solr/', 'kibana/', 'grafana/', 'owa/', 'ecp/', 'remote/',
    'webdav/', 'aspnet_client/', 'iisstart.htm', 'examples/', 'docs/api/', 'xmlrpc.php', 'readme.html', 'README.md', 'CHANGELOG.md'
)
$Script:SensitiveRx = '(\.git|\.env|\.svn|\.hg|\.DS_Store|\.ssh|id_rsa|backup|\.bak|\.old|\.sql|\.zip|\.tar|phpinfo|info\.php|server-status|server-info|web\.config|wp-config|swagger|api-docs|openapi|actuator|heapdump|\.htpasswd|\.htaccess|config\.(php|json|yml)|elmah|trace\.axd|\.bash_history|jmx-console|web-console|invoker)'
$Script:ListingRx = '(<title>Index of|Directory Listing For|\[To Parent Directory\]|Parent Directory</a>)'

function Get-PvHttpQuick([string]$Url) {
    $t = Invoke-PvRawHttp @('-sk', '-i', '-X', 'GET', $Url)
    if (-not $t) { return $null }
    $m = [regex]::Match($t, '^HTTP/\S+\s+(\d{3})')
    if (-not $m.Success) { return $null }
    $parts = $t -split "`r`n`r`n", 2
    $body = ''; if ($parts.Count -gt 1) { $body = $parts[1] }
    $loc = ''; $lm = [regex]::Match($parts[0], '(?im)^Location:\s*(\S+)'); if ($lm.Success) { $loc = $lm.Groups[1].Value }
    return @{ code = [int]$m.Groups[1].Value; len = $body.Length; body = $body; location = $loc }
}

function Format-PvSize([int]$n) { if ($n -ge 1048576) { return ('{0}MB' -f [math]::Round($n / 1048576)) } elseif ($n -ge 1024) { return ('{0}KB' -f [math]::Round($n / 1024)) } else { return "${n}B" } }

function Invoke-PvCheckDirsearch($Svc) {
    $r = New-PvResult 'dirsearch' $Svc
    $base = (Get-PvUrl $Svc '/')
    $words = $Script:WebWordlist
    if ($Wordlist -and (Test-Path $Wordlist)) { $words = @(Get-Content $Wordlist | Where-Object { $_.Trim() -and -not $_.StartsWith('#') }) }
    $started = Get-PvNow
    $found = New-Object Collections.ArrayList
    $lines = New-Object Collections.Generic.List[string]
    $real = Get-Command dirsearch -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($real) {
        # real dirsearch installed (pip install dirsearch) -> use it
        $dargs = @('-u', $base, '-q', '--no-color', '-i', '200,301,302,401,403', '--exclude-sizes=0B', '--max-time=1200')
        if ($Script:SocMode) { $dargs += @('-t', '5', '--delay=0.1') } else { $dargs += @('-t', '25') }
        if ($Script:UA) { $dargs += @('--user-agent', $Script:UA) }
        if ($Wordlist) { $dargs += @('-w', $Wordlist) }
        $out = (& $real.Source @dargs 2>&1 | Out-String) -replace "`r", '' -replace '\x1b\[[0-9;]*m', ''
        [void](Add-PvStep $r ('dirsearch ' + (($dargs | ForEach-Object { Format-PvArg $_ }) -join ' ')) $out $started)
        foreach ($m in (Get-RxAll $out '^\[?[\d:]*\]?\s*(200|301|302|401|403)\s+-\s+(\S+)\s+-\s+(\S+)(?:\s+->\s+REDIRECTS TO:\s*(\S+))?')) {
            [void]$found.Add(@{ url = $m.Groups[3].Value; code = [int]$m.Groups[1].Value; body = ''; location = $m.Groups[4].Value })
        }
        $words = @()
    } else {
        $junk = Get-PvHttpQuick ($base + 'pieva-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
        if (-not $junk) { $r.error = 'No HTTP response'; return $r }
    }
    foreach ($w in $words) {
        $u = $base + $w.TrimStart('/')
        $h = Get-PvHttpQuick $u
        if ($Script:SocMode) { Start-Sleep -Milliseconds 100 }
        if (-not $h -or $h.code -eq 404 -or $h.code -ge 500) { continue }
        if ($h.code -eq $junk.code -and [math]::Abs($h.len - $junk.len) -le 32) { continue }   # soft-404 / catch-all
        if ($h.code -notin 200, 301, 302, 401, 403) { continue }
        $line = '[{0}] {1} - {2,6} - {3}' -f (Get-Date -Format 'HH:mm:ss'), $h.code, (Format-PvSize $h.len), $u
        if ($h.location -and $h.code -in 301, 302) { $line += "  ->  REDIRECTS TO: $($h.location)" }
        $lines.Add($line); [void]$found.Add(@{ url = $u; code = $h.code; body = $h.body; location = $h.location })
    }
    if (-not $real) {
        $wl = 'built-in'; if ($Wordlist) { $wl = $Wordlist }
        $out = $(if ($lines.Count) { $lines -join "`n" } else { 'Task Completed - no paths found' })
        [void](Add-PvStep $r "Invoke-PvDirsearch -Url $base -Wordlist $wl ($($words.Count) paths) -Status 200,301,302,401,403" $out $started)
    }
    Add-PvTested $r 'dir_sensitive' '^\[[\d:]+\] (200|301|302) '
    $ok = @($found | Where-Object { $_.code -in 200, 301, 302 })
    $sens = @($ok | Where-Object { $_.code -eq 200 -and $_.url -match $Script:SensitiveRx } | ForEach-Object { $_.url })
    if ($sens.Count) { Add-PvIssue $r 'dir_sensitive' @($sens | Select-Object -First 30 | ForEach-Object { [regex]::Escape($_) }) (($sens | Select-Object -First 30) -join ', ') }
    if ($ok.Count) { Add-PvIssue $r 'dir_found' @('^\[[\d:]+\] (200|301|302) ') ("$($ok.Count) paths: " + (($ok | Select-Object -First 40 | ForEach-Object { $_.url }) -join ', ')) }
    # directory listing on every discovered folder
    $dirs = @()
    foreach ($f in $ok) {
        if ($f.code -eq 200 -and $f.url.EndsWith('/')) { $dirs += $f.url }
        elseif ($f.code -in 301, 302 -and $f.url -notmatch '\.[a-z0-9]{1,5}$') { $dirs += ($f.url.TrimEnd('/') + '/') }
    }
    $dirs = @($dirs | Select-Object -Unique | Select-Object -First 15)
    $listed = 0
    foreach ($d in $dirs) {
        $h = Get-PvHttpQuick $d
        if (-not $h) { continue }
        $hits = @($h.body -split "`n" | Where-Object { $_ -match '(<title>Index of|Directory Listing For|Parent Directory)' } | ForEach-Object { $_.Trim() } | Select-Object -First 6)
        if ($hits.Count) {
            $listed++
            [void](Add-PvStep $r "$($Script:CurlName) -sk -m 15 '$d' | Select-String -Pattern 'Index of','Directory Listing For','Parent Directory'" ($hits -join "`n"))
            Add-PvIssue $r 'http_dirlisting' @($Script:ListingRx) $d
        }
    }
    if ($dirs.Count -and -not $listed) { Add-PvTested $r 'http_dirlisting' }
    return $r
}
