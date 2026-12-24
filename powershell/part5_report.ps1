
# ------------------------------------------------------------------------------------------------ evidence view (shared by PNG + HTML)
$Script:OutMax = 40
$Script:Cols = 120

function Get-PvShownSteps($R, [string]$OnlyKey, $SafeTest) {
    $idx = @(0..([math]::Max(0, $R.steps.Count - 1))); if (-not $R.steps.Count) { return @() }
    if ($SafeTest) { if ($SafeTest.step -ge 0 -and $SafeTest.step -lt $R.steps.Count) { return @([int]$SafeTest.step) }; return $idx }
    if ($OnlyKey) {
        $used = @($R.marks | Where-Object { $_[2] -eq $OnlyKey } | ForEach-Object { [int]$_[0] } | Sort-Object -Unique)
        if ($used.Count -and $used -notcontains -1) { return $used }
    }
    return $idx
}

function Get-PvMarks($R, [int]$Step, [string]$Kind, [string]$OnlyKey) {
    return @($R.marks | Where-Object { $_[3] -eq $Kind -and ([int]$_[0] -eq -1 -or [int]$_[0] -eq $Step) -and (-not $OnlyKey -or $_[2] -eq $OnlyKey) } | ForEach-Object { $_[1] })
}

function Get-PvView($R, [string]$OnlyKey, $SafeTest) {
    # returns list of @{ text; kind('prompt'|'out'); hl('red'|'yellow'|'green'|'') ; cmd }
    $rows = New-Object Collections.ArrayList
    foreach ($si in (Get-PvShownSteps $R $OnlyKey $SafeTest)) {
        $st = $R.steps[$si]
        if ($SafeTest) { $reds = @($SafeTest.safe); $yels = @(); $hlName = 'green' }
        else { $reds = Get-PvMarks $R $si 'red' $OnlyKey; $yels = Get-PvMarks $R $si 'yellow' $OnlyKey; $hlName = 'red' }
        $lines = @($st.output -split "`n")
        $cmd = $st.cmd
        if ($lines.Count -gt $Script:OutMax) {
            $hits = @(); for ($i = 0; $i -lt $lines.Count; $i++) { foreach ($m in ($reds + $yels)) { if ($lines[$i].Trim() -and (Test-Rx $lines[$i] $m)) { $hits += $i; break } } }
            if ($hits.Count) {
                $tokens = @()
                foreach ($i in $hits) {
                    if ($tokens | Where-Object { $lines[$i].ToLower().Contains($_.ToLower()) }) { continue }
                    $words = @([regex]::Matches($lines[$i], '[A-Za-z0-9][\w.@/+-]*[A-Za-z0-9]') | ForEach-Object { $_.Value } | Where-Object { $_.Length -ge 3 })
                    if ($words.Count) { $tokens += ($words | Sort-Object Length -Descending | Select-Object -First 1) }
                    if ($tokens.Count -ge 6) { break }
                }
                $keep = @(); for ($i = 0; $i -lt $lines.Count; $i++) { if (($hits -contains $i) -or ($tokens | Where-Object { $lines[$i].ToLower().Contains($_.ToLower()) })) { $keep += $i } }
                $keep = @($keep | Select-Object -First $Script:OutMax)
                $lines = @($keep | ForEach-Object { $lines[$_] })
                if ($Style -eq 'kali') { $cmd += " | grep -iE '" + ($tokens -join '|') + "'" }
                else { $cmd += " | Select-String -Pattern " + (($tokens | ForEach-Object { "'" + $_ + "'" }) -join ',') }
            } else {
                $lines = @($lines[0..($Script:OutMax - 1)])
                if ($Style -eq 'kali') { $cmd += " | head -n $($Script:OutMax)" } else { $cmd += " | Select-Object -First $($Script:OutMax)" }
            }
        }
        if ($Style -eq 'kali') {
            [void]$rows.Add(@{ text = $Script:KaliLine1; kind = 'k1'; hl = '' })
            [void]$rows.Add(@{ text = "$($Script:KaliLine2)$cmd"; kind = 'k2'; hl = '' })
        } else { [void]$rows.Add(@{ text = "$($Script:PromptText)$cmd"; kind = 'prompt'; hl = '' }) }
        foreach ($ln in $lines) {
            $hl = ''
            if ($ln.Trim()) {
                foreach ($m in $reds) { if (Test-Rx $ln $m) { $hl = $hlName; break } }
                if (-not $hl) { foreach ($m in $yels) { if (Test-Rx $ln $m) { $hl = 'yellow'; break } } }
            }
            [void]$rows.Add(@{ text = $ln; kind = 'out'; hl = $hl })
        }
    }
    if ($Style -eq 'kali') {
        [void]$rows.Add(@{ text = $Script:KaliLine1; kind = 'k1'; hl = '' })
        [void]$rows.Add(@{ text = $Script:KaliLine2; kind = 'k2'; hl = ''; cursor = $true })
    } else { [void]$rows.Add(@{ text = $Script:PromptText; kind = 'prompt'; hl = ''; cursor = $true }) }
    return ,$rows
}

function Get-PvShotTime($R, [string]$OnlyKey, $SafeTest) {
    $t = $null
    foreach ($i in (Get-PvShownSteps $R $OnlyKey $SafeTest)) { try { $d = [datetimeoffset]::Parse($R.steps[$i].ts); if (-not $t -or $d -gt $t) { $t = $d } } catch { } }
    if (-not $t) { $t = [datetimeoffset]::Now }
    return $t.LocalDateTime
}

# ------------------------------------------------------------------------------------------------ PNG (Windows PowerShell console look)
function Draw-PvCells($G, [string]$Text, $Font, $Brush, [float]$X, [float]$Y, [float]$Cw, [int]$StartCol, $Fmt) {
    # draws char-by-char on a fixed grid; wide glyphs (㉿) take two cells and use a fallback font
    $col = $StartCol
    foreach ($ch in $Text.ToCharArray()) {
        if ([int]$ch -eq 0x327F) { $G.DrawString([string]$ch, $Script:WideFont, $Brush, $X + $col * $Cw - 1, $Y + 1, $Fmt); $col += 2; continue }
        if ($ch -ne ' ') { $G.DrawString([string]$ch, $Font, $Brush, $X + $col * $Cw, $Y, $Fmt) }
        $col++
    }
    return $col
}

function Save-PvPng($R, [string]$Path, [string]$OnlyKey = '', $SafeTest = $null) {
    if (-not $Script:CanDraw) { return '' }
    $rows = Get-PvView $R $OnlyKey $SafeTest
    $wrapped = New-Object Collections.ArrayList
    foreach ($row in $rows) {
        $t = [string]$row.text; if ($t.Length -eq 0) { [void]$wrapped.Add(@{ text = ''; kind = $row.kind; hl = $row.hl; first = $true; cursor = $row.cursor }); continue }
        for ($i = 0; $i -lt $t.Length; $i += $Script:Cols) {
            $piece = $t.Substring($i, [math]::Min($Script:Cols, $t.Length - $i))
            [void]$wrapped.Add(@{ text = $piece; kind = $row.kind; hl = $row.hl; first = ($i -eq 0); cursor = ($row.cursor -and ($i + $Script:Cols -ge $t.Length)) })
        }
    }
    $kali = ($Style -eq 'kali')
    $font = New-Object Drawing.Font($Script:FontName, 15, [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $bold = New-Object Drawing.Font($Script:FontName, 15, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
    $ui = New-Object Drawing.Font('Segoe UI', 12, [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $uib = New-Object Drawing.Font('Segoe UI', 12, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
    $tmp = New-Object Drawing.Bitmap(10, 10); $g0 = [Drawing.Graphics]::FromImage($tmp)
    $fmt = [Drawing.StringFormat]::GenericTypographic; $fmt.FormatFlags = $fmt.FormatFlags -bor [Drawing.StringFormatFlags]::MeasureTrailingSpaces
    $cw = $g0.MeasureString(('M' * 100), $font, 100000, $fmt).Width / 100; $g0.Dispose(); $tmp.Dispose()
    $lh = 19; $padX = 12; $padY = 10
    if ($kali) { $topBar = 26; $titleH = 30; $menuH = 24; $bottom = 0 } else { $topBar = 0; $titleH = 30; $menuH = 0; $bottom = 30 }
    $W = [int]($padX * 2 + $Script:Cols * $cw); $H = $topBar + $titleH + $menuH + $padY * 2 + $lh * $wrapped.Count + $bottom
    $bmp = New-Object Drawing.Bitmap($W, $H)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.TextRenderingHint = [Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $B = { param($r, $gg, $b) New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb($r, $gg, $b)) }
    $clock = (Get-PvShotTime $R $OnlyKey $SafeTest).ToString($ClockFormat)
    if ($kali) {
        $bg = [Drawing.Color]::FromArgb(35, 37, 46); $fgb = & $B 230 230 230
        $g.Clear($bg)
        $g.FillRectangle((& $B 24 25 32), 0, 0, $W, $topBar)
        $sz = $g.MeasureString($clock, $uib); $g.DrawString($clock, $uib, (& $B 225 228 235), $W - $sz.Width - 14, 5)
        $g.FillRectangle((& $B 44 46 56), 0, $topBar, $W, $titleH)
        $title = "$($Script:KaliUser)@$($Script:KaliHost): ~"; $sz = $g.MeasureString($title, $uib)
        $g.DrawString($title, $uib, (& $B 220 220 225), ($W - $sz.Width) / 2, $topBar + 7)
        $pen = New-Object Drawing.Pen([Drawing.Color]::FromArgb(210, 210, 215), 2)
        $x = $W - 22; $g.DrawLine($pen, $x - 5, $topBar + 10, $x + 5, $topBar + 20); $g.DrawLine($pen, $x - 5, $topBar + 20, $x + 5, $topBar + 10)
        $x -= 30; $g.DrawRectangle($pen, $x - 5, $topBar + 10, 10, 10); $x -= 30; $g.DrawLine($pen, $x - 5, $topBar + 19, $x + 5, $topBar + 19)
        $g.DrawRectangle($pen, 10, $topBar + 8, 16, 14)
        $g.FillRectangle((& $B 40 42 52), 0, $topBar + $titleH, $W, $menuH)
        $mx = 12; foreach ($it in @('File', 'Actions', 'Edit', 'View', 'Help')) { $g.DrawString($it, $ui, (& $B 200 200 205), $mx, $topBar + $titleH + 4); $mx += $g.MeasureString($it, $ui).Width + 18 }
    } else {
        $bg = [Drawing.Color]::FromArgb(12, 12, 12); $fgb = & $B 204 204 204
        $g.Clear($bg)
        $g.FillRectangle([Drawing.Brushes]::White, 0, 0, $W, $titleH)
        $g.FillRectangle((& $B 1 36 86), 9, 8, 16, 14)
        $g.DrawString('>_', (New-Object Drawing.Font('Consolas', 9, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)), [Drawing.Brushes]::White, 10, 9)
        $g.DrawString($Script:WindowTitle, $ui, [Drawing.Brushes]::Black, 32, 7)
        $pen = New-Object Drawing.Pen([Drawing.Color]::FromArgb(40, 40, 40), 1)
        $x = $W - 30; $g.DrawLine($pen, $x - 5, 10, $x + 5, 20); $g.DrawLine($pen, $x - 5, 20, $x + 5, 10)
        $x -= 46; $g.DrawRectangle($pen, $x - 5, 10, 10, 10); $x -= 46; $g.DrawLine($pen, $x - 5, 15, $x + 5, 15)
    }
    $top = $topBar + $titleH + $menuH + $padY
    $boxCol = @{ red = [Drawing.Color]::FromArgb(255, 40, 40); yellow = [Drawing.Color]::FromArgb(255, 196, 0); green = [Drawing.Color]::FromArgb(40, 205, 95) }
    $i = 0
    while ($i -lt $wrapped.Count) {
        $k = $wrapped[$i].hl
        if ($k) {
            $j = $i; while ($j + 1 -lt $wrapped.Count -and $wrapped[$j + 1].hl -eq $k) { $j++ }
            $maxc = 0; for ($q = $i; $q -le $j; $q++) { $maxc = [math]::Max($maxc, ([string]$wrapped[$q].text).TrimEnd().Length) }
            $g.DrawRectangle((New-Object Drawing.Pen($boxCol[$k], 3)), [int]($padX - 4), [int]($top + $i * $lh - 1), [int]([math]::Min($Script:Cols, $maxc) * $cw + 8), [int](($j - $i + 1) * $lh + 2))
            $i = $j + 1
        } else { $i++ }
    }
    $yellow = & $B 249 241 165; $gray = & $B 150 150 150; $cyan = & $B 58 150 221
    $kGreen = & $B 62 207 142; $kBlue = & $B 64 141 255; $kRed = & $B 255 75 75
    for ($n = 0; $n -lt $wrapped.Count; $n++) {
        $row = $wrapped[$n]; $y = $top + $n * $lh; $t = [string]$row.text; $endCol = $t.Length
        if ($row.kind -eq 'k1' -and $row.first) {
            $lc = $kGreen; $uc = $kBlue; if ($Script:KaliRoot) { $lc = $kBlue; $uc = $kRed }
            $c = Draw-PvCells $g '┌──(' $font $lc $padX $y $cw 0 $fmt
            $c = Draw-PvCells $g "$($Script:KaliUser)㉿$($Script:KaliHost)" $bold $uc $padX $y $cw $c $fmt
            $c = Draw-PvCells $g ')-[' $font $lc $padX $y $cw $c $fmt
            $c = Draw-PvCells $g '~' $bold $fgb $padX $y $cw $c $fmt
            $endCol = Draw-PvCells $g ']' $font $lc $padX $y $cw $c $fmt
        } elseif ($row.kind -eq 'k2' -and $row.first) {
            $lc = $kGreen; $uc = $kBlue; $sym = '$'; if ($Script:KaliRoot) { $lc = $kBlue; $uc = $kRed; $sym = '#' }
            $c = Draw-PvCells $g '└─' $font $lc $padX $y $cw 0 $fmt
            $c = Draw-PvCells $g $sym $bold $uc $padX $y $cw $c $fmt
            $rest = ''; if ($t.Length -gt $Script:KaliLine2.Length) { $rest = $t.Substring($Script:KaliLine2.Length) }
            $endCol = Draw-PvCells $g (' ' + $rest) $font $fgb $padX $y $cw $c $fmt
        } elseif ($row.kind -eq 'prompt' -and $row.first) {
            $pl = $Script:PromptText.Length
            $g.DrawString($t.Substring(0, [math]::Min($pl, $t.Length)), $font, $fgb, $padX, $y, $fmt)
            $rest = ''; if ($t.Length -gt $pl) { $rest = $t.Substring($pl) }
            $col = $pl; $expectCmd = $true
            foreach ($tok in [regex]::Matches($rest, "'[^']*'|\S+|\s+")) {
                $v = $tok.Value; $b = $fgb
                if ($v -match '^\s+$') { } elseif ($v -eq '|' -or $v -eq ';') { $expectCmd = $true } elseif ($expectCmd) { $b = $yellow; $expectCmd = $false }
                elseif ($v.StartsWith('-')) { $b = $gray } elseif ($v.StartsWith("'")) { $b = $cyan }
                $g.DrawString($v, $font, $b, $padX + $col * $cw, $y, $fmt); $col += $v.Length
            }
        } else { $g.DrawString($t, $font, $fgb, $padX, $y, $fmt) }
        if ($row.cursor) {
            if ($kali) { $g.FillRectangle($fgb, [float]($padX + ($endCol + 0) * $cw), [float]($y + 2), [float]$cw, [float]($lh - 5)) }
            else { $g.FillRectangle($fgb, [float]($padX + $t.Length * $cw), [float]($y + $lh - 4), [float]$cw, [float]2) }
        }
    }
    if (-not $kali) {
        $tb = $H - $bottom
        $g.FillRectangle((& $B 32 32 32), 0, $tb, $W, $bottom)
        $sz = $g.MeasureString($clock, $ui); $g.DrawString($clock, $ui, [Drawing.Brushes]::White, $W - $sz.Width - 14, $tb + 7)
    }
    $g.Dispose()
    $dir = Split-Path $Path -Parent; if (-not (Test-Path $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    return $Path
}

function Write-PvEvidence($R) {
    if ($R.status -eq 'N/A' -or -not $R.steps.Count) { return }
    $label = Get-PvSafeName ((Get-PvLabel $R) -replace ':', '_')
    $base = Join-Path (Join-Path $Script:Out "checks\$($R.check)") $label
    $dir = Split-Path $base -Parent; if (-not (Test-Path $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PieVa evidence | check=$($R.check) target=$(Get-PvLabel $R) status=$($R.status)")
    foreach ($i in $R.issues) { $d = ''; if ($R.details.ContainsKey($i.key)) { $d = ' :: ' + ($R.details[$i.key] -join '; ') }; [void]$sb.AppendLine("# [$($i.severity)] $($i.title)$d") }
    foreach ($n in $R.notes) { [void]$sb.AppendLine("# note: $n") }
    if ($R.error) { [void]$sb.AppendLine("# error: $($R.error)") }
    [void]$sb.AppendLine()
    foreach ($st in $R.steps) { [void]$sb.AppendLine("# executed: $($st.started)  finished: $($st.ts)"); [void]$sb.AppendLine("$($Script:PromptText)$($st.cmd)"); [void]$sb.AppendLine($st.output); [void]$sb.AppendLine() }
    [IO.File]::WriteAllText("$base.txt", $sb.ToString(), [Text.Encoding]::UTF8)
    $R.evidence_txt = "$base.txt"
    if ($NoPng -or $R.status -eq 'ERROR') { return }
    try {
        $R.evidence_png = Save-PvPng $R "$base.png"
        foreach ($iss in $R.issues) {
            $p = Join-Path (Join-Path $Script:Out ('findings\' + (Get-PvSafeName "$($iss.severity)_$($iss.title)" 100))) "$label`_$($R.check).png"
            $R.issue_pngs[$iss.key] = Save-PvPng $R $p $iss.key
        }
        if (-not $NoSafePng) {
            foreach ($t in $R.tests) {
                if (@($R.issues | Where-Object { $_.key -eq $t.issue.key }).Count) { continue }
                $p = Join-Path (Join-Path $Script:Out ('not_vulnerable\' + (Get-PvSafeName $t.issue.title 100))) "$label`_$($R.check).png"
                $R.safe_pngs[$t.issue.key] = Save-PvPng $R $p '' $t
            }
        }
    } catch { [void]$R.notes.Add("PNG render failed: $($_.Exception.Message)") }
}

# ------------------------------------------------------------------------------------------------ HTML report
function ConvertTo-PvHtml([string]$s) { return [Net.WebUtility]::HtmlEncode($s) }

function Get-PvHtmlConsole($R, [string]$OnlyKey, $SafeTest) {
    $rows = Get-PvView $R $OnlyKey $SafeTest
    $sb = New-Object Text.StringBuilder
    $clock = (Get-PvShotTime $R $OnlyKey $SafeTest).ToString($ClockFormat)
    if ($Style -eq 'kali') {
        [void]$sb.Append("<div class='win kali'><div class='kclock'>$clock</div><div class='ktb'>$(ConvertTo-PvHtml "$($Script:KaliUser)@$($Script:KaliHost): ~")<span class='kbtn'>&#x2014; &#x2610; &#x2715;</span></div><div class='kmenu'>File&nbsp;&nbsp;&nbsp; Actions&nbsp;&nbsp;&nbsp; Edit&nbsp;&nbsp;&nbsp; View&nbsp;&nbsp;&nbsp; Help</div><pre class='kcon'>")
    } else {
        [void]$sb.Append("<div class='win'><div class='tb'><span class='ic'>&gt;_</span>$(ConvertTo-PvHtml $Script:WindowTitle)<span class='btn'>&#x2014; &#x2610; &#x2715;</span></div><pre class='con'>")
    }
    $lc = 'kg'; $uc = 'kb'; $sym = '$'; if ($Script:KaliRoot) { $lc = 'kb'; $uc = 'kr'; $sym = '#' }
    foreach ($row in $rows) {
        $cls = ''; if ($row.hl) { $cls = " class='hl-$($row.hl)'" }
        $cur = ''; if ($row.cursor) { if ($Style -eq 'kali') { $cur = "<span class='kcur'>&#x2588;</span>" } else { $cur = "<span class='cur'>_</span>" } }
        if ($row.kind -eq 'k1') { $t = "<span class='$lc'>&#x250C;&#x2500;&#x2500;(</span><b class='$uc'>$(ConvertTo-PvHtml $Script:KaliUser)&#x327F;$(ConvertTo-PvHtml $Script:KaliHost)</b><span class='$lc'>)-[</span><b>~</b><span class='$lc'>]</span>" }
        elseif ($row.kind -eq 'k2') { $t = "<span class='$lc'>&#x2514;&#x2500;</span><b class='$uc'>$sym</b> " + (ConvertTo-PvHtml ([string]$row.text).Substring([math]::Min($Script:KaliLine2.Length, ([string]$row.text).Length))) }
        else { $t = ConvertTo-PvHtml ([string]$row.text) }
        [void]$sb.Append("<span$cls>$t$cur</span>`n")
    }
    if ($Style -eq 'kali') { [void]$sb.Append('</pre></div>') } else { [void]$sb.Append("</pre><div class='clock'>$clock</div></div>") }
    return $sb.ToString()
}

function Write-PvHtml([string]$Path) {
    $sev = @('Critical', 'High', 'Medium', 'Low', 'Info')
    $agg = [ordered]@{}
    foreach ($r in $Script:Results) { foreach ($i in $r.issues) {
        if (-not $agg.Contains($i.title)) { $agg[$i.title] = @{ issue = $i; items = New-Object Collections.ArrayList } }
        [void]$agg[$i.title].items.Add($r) } }
    $order = @($agg.Values | Sort-Object { [int]$_.issue.manual }, { [array]::IndexOf($sev, $_.issue.severity) }, { - $_.issue.cvss })
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append(@"
<!DOCTYPE html><html><head><meta charset='utf-8'><title>PieVa VA Report</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1f2a44;background:#f4f6fa}h1{margin:0}h2{border-bottom:2px solid #1f2a44;padding-bottom:4px}
table{border-collapse:collapse;margin:8px 0 18px}td,th{border:1px solid #c9ced8;padding:5px 9px;font-size:13px;vertical-align:top}th{background:#1f2a44;color:#fff}
.Critical{background:#7b0000;color:#fff}.High{background:#d32f2f;color:#fff}.Medium{background:#f57c00;color:#fff}.Low{background:#fbc02d}.Info{background:#1976d2;color:#fff}
.sev{font-weight:bold;text-align:center}.card{background:#fff;border:1px solid #d6dbe4;border-radius:6px;padding:12px 16px;margin:14px 0}
.win{border:1px solid #888;margin:10px 0;max-width:1180px;box-shadow:0 1px 4px rgba(0,0,0,.25)}.tb{background:#fff;color:#000;font:12px Segoe UI;padding:6px 10px;position:relative}
.ic{background:#012456;color:#fff;font:bold 9px Consolas;padding:1px 3px;margin-right:8px}.btn{position:absolute;right:12px;letter-spacing:22px;color:#333}
.con{background:#0c0c0c;color:#cccccc;font:14px Consolas,'Courier New',monospace;margin:0;padding:8px 10px;white-space:pre-wrap;word-break:break-all}
.con span{display:inline-block;min-width:1px}.hl-red{outline:3px solid #ff2828;outline-offset:1px}.hl-green{outline:3px solid #28cd5f;outline-offset:1px}.hl-yellow{outline:3px solid #ffc400;outline-offset:1px}
.cur{text-decoration:none}.clock{background:#202020;color:#fff;text-align:right;font:12px Segoe UI;padding:7px 14px}.nv{background:#d4edda}
.kali{background:#23252e}.kclock{background:#181920;color:#e1e4eb;text-align:right;font:bold 12px Segoe UI;padding:5px 14px}.ktb{background:#2c2e38;color:#dcdce1;text-align:center;font:bold 12px Segoe UI;padding:7px;position:relative}
.kbtn{position:absolute;right:12px;letter-spacing:14px}.kmenu{background:#282a34;color:#c8c8cd;font:12px Segoe UI;padding:4px 12px}
.kcon{background:#23252e;color:#e6e6e6;font:14px 'Fira Code',Consolas,monospace;margin:0;padding:8px 12px;white-space:pre-wrap;word-break:break-all}
.kg{color:#3ecf8e}.kb{color:#408dff}.kr{color:#ff4b4b}.kcur{color:#e6e6e6}
</style></head><body>
"@)
    $m = $Script:Meta
    [void]$sb.Append("<h1>$(ConvertTo-PvHtml $m.title)</h1><p>Engagement <b>$(ConvertTo-PvHtml $m.engagement)</b> &middot; Scan $(ConvertTo-PvHtml $m.started) &rarr; $(ConvertTo-PvHtml $m.finished) &middot; Scanner $(ConvertTo-PvHtml $m.scanner) ($(ConvertTo-PvHtml $m.source_ips)) &middot; Mode $(ConvertTo-PvHtml $m.mode) &middot; Active hosts $($m.hosts_active) / not active $($m.hosts_inactive)</p>")
    [void]$sb.Append('<h2>Summary</h2><table><tr><th>Severity</th><th>Findings</th><th>Instances</th></tr>')
    foreach ($s in $sev) { $f = @($order | Where-Object { $_.issue.severity -eq $s -and -not $_.issue.manual }); $n = ($f | ForEach-Object { $_.items.Count } | Measure-Object -Sum).Sum
        [void]$sb.Append("<tr><td class='sev $s'>$s</td><td>$($f.Count)</td><td>$([int]$n)</td></tr>") }
    [void]$sb.Append('</table>')
    [void]$sb.Append('<h2>Findings</h2>')
    $no = 0
    foreach ($a in $order) {
        $no++; $i = $a.issue
        $hosts = ($a.items | ForEach-Object { Get-PvLabel $_ } | Sort-Object -Unique) -join ', '
        $st = 'Confirmed'; if ($i.manual) { $st = 'Manual verification' }
        [void]$sb.Append("<div class='card'><h3>$no. $(ConvertTo-PvHtml $i.title) <span class='sev $($i.severity)' style='padding:2px 8px'>$($i.severity) $($i.cvss)</span> <small>$st</small></h3>")
        [void]$sb.Append("<p><b>Affected:</b> $(ConvertTo-PvHtml $hosts)</p><p>$(ConvertTo-PvHtml $i.description)</p><p><b>Remediation:</b> $(ConvertTo-PvHtml $i.remediation)</p>")
        foreach ($r in ($a.items | Select-Object -First 3)) { [void]$sb.Append("<p><b>PoC - $(ConvertTo-PvHtml (Get-PvLabel $r))</b></p>" + (Get-PvHtmlConsole $r $i.key $null)) }
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append('<h2>Not vulnerable (PoC)</h2>')
    foreach ($r in $Script:Results) { foreach ($t in $r.tests) {
        if ((Get-PvTestStatus $r $t.issue.key) -ne 'Not Vulnerable') { continue }
        [void]$sb.Append("<div class='card nv'><b>$(ConvertTo-PvHtml $t.issue.title)</b> - $(ConvertTo-PvHtml (Get-PvLabel $r)) : Not Vulnerable" + (Get-PvHtmlConsole $r '' $t) + '</div>') } }
    [void]$sb.Append('<h2>Open services</h2><table><tr><th>Host</th><th>Port</th><th>Service</th><th>TLS</th><th>Banner</th></tr>')
    foreach ($s in $Script:Services) { [void]$sb.Append("<tr><td>$($s.host)</td><td>$($s.port)/$($s.proto)</td><td>$($s.name)</td><td>$(if ($s.tunnel) { 'yes' })</td><td>$(ConvertTo-PvHtml $s.banner)</td></tr>") }
    [void]$sb.Append('</table><p><i>For authorised security testing only. Generated by PieVa for PowerShell ' + $PieVaVersion + ' by ' + $PieVaAuthor + '.</i></p></body></html>')
    [IO.File]::WriteAllText($Path, $sb.ToString(), [Text.Encoding]::UTF8)
}

# ------------------------------------------------------------------------------------------------ XLSX (OpenXML, no Office needed)
function ConvertTo-PvXml([string]$s) { if ($null -eq $s) { return '' }; return [Security.SecurityElement]::Escape(($s -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')) }

function Get-PvSheetXml([object[]]$Rows, [int[]]$Widths, [int]$HeaderRow = 1) {
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">')
    if ($HeaderRow -gt 0) { [void]$sb.Append("<sheetViews><sheetView workbookViewId=""0""><pane ySplit=""$HeaderRow"" topLeftCell=""A$($HeaderRow + 1)"" activePane=""bottomLeft"" state=""frozen""/></sheetView></sheetViews>") }
    [void]$sb.Append('<cols>'); for ($c = 0; $c -lt $Widths.Count; $c++) { [void]$sb.Append("<col min=""$($c + 1)"" max=""$($c + 1)"" width=""$($Widths[$c])"" customWidth=""1""/>") }; [void]$sb.Append('</cols><sheetData>')
    $rn = 0
    foreach ($row in $Rows) {
        $rn++; [void]$sb.Append("<row r=""$rn"">")
        $cn = 0
        foreach ($cell in $row) {
            $cn++; $ref = ''; $q = $cn; while ($q -gt 0) { $m = ($q - 1) % 26; $ref = [char](65 + $m) + $ref; $q = [math]::Floor(($q - 1) / 26) }
            $style = 10; $val = $cell
            if ($cell -is [hashtable]) { $style = $cell.s; $val = $cell.v }
            if ($val -is [int] -or $val -is [double]) { [void]$sb.Append("<c r=""$ref$rn"" s=""$style""><v>$val</v></c>") }
            else { [void]$sb.Append("<c r=""$ref$rn"" s=""$style"" t=""inlineStr""><is><t xml:space=""preserve"">$(ConvertTo-PvXml ([string]$val))</t></is></c>") }
        }
        [void]$sb.Append('</row>')
    }
    [void]$sb.Append('</sheetData></worksheet>')
    return $sb.ToString()
}

function Write-PvXlsx([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $sevStyle = @{ Critical = 2; High = 3; Medium = 4; Low = 5; Info = 6 }
    $resStyle = @{ 'Vulnerable' = 7; 'Manual Verification' = 8; 'MANUAL_VERIFICATION' = 8; 'Not Vulnerable' = 9; 'SAFE' = 9 }
    $H = { param($t) @{ v = $t; s = 1 } }
    $sevs = @('Critical', 'High', 'Medium', 'Low', 'Info')
    $m = $Script:Meta
    # findings aggregation
    $agg = [ordered]@{}
    foreach ($r in $Script:Results) { foreach ($i in $r.issues) {
        if (-not $agg.Contains($i.title)) { $agg[$i.title] = @{ issue = $i; hosts = New-Object Collections.ArrayList; details = New-Object Collections.ArrayList; ev = '' } }
        $a = $agg[$i.title]; $lb = Get-PvLabel $r; if (-not $a.hosts.Contains($lb)) { [void]$a.hosts.Add($lb) }
        if ($r.details.ContainsKey($i.key)) { foreach ($d in $r.details[$i.key]) { [void]$a.details.Add("${lb}: $d") } }
        if (-not $a.ev -and $r.issue_pngs.ContainsKey($i.key)) { $a.ev = $r.issue_pngs[$i.key] } } }
    $order = @($agg.Values | Sort-Object { [int]$_.issue.manual }, { [array]::IndexOf($sevs, $_.issue.severity) }, { - $_.issue.cvss })
    $rel = { param($p) if ($p) { $p.Replace($Script:Out, '').TrimStart('\', '/') } else { '' } }
    # Summary
    $sum = @(, @(@{ v = $m.title; s = 11 }), , @(''))
    foreach ($kv in @(@('Client / Project', $m.project), @('Engagement ID', $m.engagement), @('Scan mode', $m.mode), @('Scan started', $m.started), @('Scan finished', $m.finished),
            @('Tool', "PieVa for PowerShell $PieVaVersion by $PieVaAuthor"), @('Scanner host', $m.scanner), @('Source IP(s)', $m.source_ips), @('HTTP User-Agent', $m.user_agent),
            @('Approved scan window', $(if ($m.window) { $m.window } else { 'not restricted' })), @('Targets', $m.targets),
            @('Active hosts (ping)', $(if ($null -ne $m.hosts_active) { [string]$m.hosts_active } else { 'not checked' })), @('Not active hosts', $(if ($null -ne $m.hosts_inactive) { [string]$m.hosts_inactive } else { 'not checked' })),
            @('Open services', [string]$Script:Services.Count))) { $sum += , @(@{ v = $kv[0]; s = 12 }, [string]$kv[1]) }
    $sum += , @(''); $sum += , @((& $H 'Severity'), (& $H 'Confirmed (unique)'), (& $H 'Manual verification'), (& $H 'Affected instances'))
    foreach ($s in $sevs) {
        $c = @($order | Where-Object { $_.issue.severity -eq $s -and -not $_.issue.manual }).Count
        $mv = @($order | Where-Object { $_.issue.severity -eq $s -and $_.issue.manual }).Count
        $n = (@($order | Where-Object { $_.issue.severity -eq $s }) | ForEach-Object { $_.hosts.Count } | Measure-Object -Sum).Sum
        $sum += , @(@{ v = $s; s = $sevStyle[$s] }, [int]$c, [int]$mv, [int]$n)
    }
    $tc = @(); foreach ($r in $Script:Results) { foreach ($t in $r.tests) { $tc += , @($r, $t) } }
    $sum += , @(''); $sum += , @((& $H 'Test cases'), (& $H 'Count'))
    foreach ($lbl in @('Vulnerable', 'Manual Verification', 'Not Vulnerable')) { $sum += , @(@{ v = $lbl; s = $resStyle[$lbl] }, [int](@($tc | Where-Object { (Get-PvTestStatus $_[0] $_[1].issue.key) -eq $lbl }).Count)) }
    # Findings
    $fr = @(, @((& $H 'S.No'), (& $H 'Vulnerability'), (& $H 'Severity'), (& $H 'CVSS v3.1'), (& $H 'Status'), (& $H 'Affected Host(s)'), (& $H 'Count'), (& $H 'Details'), (& $H 'Description'), (& $H 'Remediation'), (& $H 'Evidence')))
    $no = 0
    foreach ($a in $order) { $no++; $i = $a.issue; $stt = 'Confirmed'; if ($i.manual) { $stt = 'Manual Verification' }
        $fr += , @([int]$no, $i.title, @{ v = $i.severity; s = $sevStyle[$i.severity] }, [double]$i.cvss, @{ v = $stt; s = $resStyle[$(if ($i.manual) { 'Manual Verification' } else { 'Vulnerable' })] },
            ($a.hosts -join "`n"), [int]$a.hosts.Count, (($a.details | Select-Object -First 40) -join "`n"), $i.description, $i.remediation, (& $rel $a.ev)) }
    # Test cases
    $tr = @(, @((& $H 'S.No'), (& $H 'Host'), (& $H 'Hostname'), (& $H 'Port'), (& $H 'Check'), (& $H 'Test Case'), (& $H 'Severity (if vulnerable)'), (& $H 'Result'), (& $H 'Tested At'), (& $H 'PoC Evidence')))
    $no = 0
    foreach ($x in $tc) { $no++; $r = $x[0]; $t = $x[1]; $st = Get-PvTestStatus $r $t.issue.key
        $ev = $(if ($st -eq 'Not Vulnerable') { $r.safe_pngs[$t.issue.key] } else { $r.issue_pngs[$t.issue.key] }); if (-not $ev) { $ev = $r.evidence_png }
        $when = ''; if ($t.step -ge 0 -and $t.step -lt $r.steps.Count) { $when = ($r.steps[$t.step].ts -replace 'T', ' ').Substring(0, 19) }
        $tr += , @([int]$no, $r.host, $r.hostname, [int]$r.port, $r.check, $t.issue.title, @{ v = $t.issue.severity; s = $sevStyle[$t.issue.severity] }, @{ v = $st; s = $resStyle[$st] }, $when, (& $rel $ev)) }
    # Host results
    $hr = @(, @((& $H 'Host'), (& $H 'Hostname'), (& $H 'Port'), (& $H 'Proto'), (& $H 'Check'), (& $H 'Status'), (& $H 'Findings'), (& $H 'Notes / Errors'), (& $H 'Evidence')))
    foreach ($r in $Script:Results) { $hr += , @($r.host, $r.hostname, [int]$r.port, $r.proto, $r.check, @{ v = $r.status; s = $(if ($resStyle.ContainsKey($r.status)) { $resStyle[$r.status] } else { 10 }) },
            (($r.issues | ForEach-Object { "[$($_.severity)] $($_.title)" }) -join "`n"), ((@($r.notes) + @($r.error) | Where-Object { $_ }) -join "`n"), (& $rel $r.evidence_png)) }
    # Services
    $sr = @(, @((& $H 'Host'), (& $H 'Hostname'), (& $H 'Port'), (& $H 'Proto'), (& $H 'Service'), (& $H 'TLS'), (& $H 'Banner')))
    foreach ($s in $Script:Services) { $sr += , @($s.host, $s.hostname, [int]$s.port, $s.proto, $s.name, $(if ($s.tunnel) { 'yes' } else { '' }), $s.banner) }

    $sheets = [ordered]@{
        'Summary'      = Get-PvSheetXml $sum @(28, 60, 20, 20) 0
        'Findings'     = Get-PvSheetXml $fr @(6, 42, 11, 9, 14, 30, 7, 50, 60, 60, 34)
        'Test Cases'   = Get-PvSheetXml $tr @(6, 16, 22, 7, 12, 50, 13, 18, 20, 44)
        'Host Results' = Get-PvSheetXml $hr @(16, 22, 7, 6, 13, 22, 70, 40, 34)
        'Services'     = Get-PvSheetXml $sr @(16, 22, 7, 6, 16, 6, 60)
    }
    $styles = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="5"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FF000000"/><name val="Calibri"/></font><font><b/><sz val="18"/><color rgb="FF1F2A44"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="11"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF1F2A44"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FF7B0000"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD32F2F"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFF57C00"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFBC02D"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1976D2"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF8D7DA"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFF3CD"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD4EDDA"/></patternFill></fill></fills>
<borders count="2"><border/><border><left style="thin"><color rgb="FFBFBFBF"/></left><right style="thin"><color rgb="FFBFBFBF"/></right><top style="thin"><color rgb="FFBFBFBF"/></top><bottom style="thin"><color rgb="FFBFBFBF"/></bottom></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="13">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="1" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="2" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="0" fillId="8" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="9" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="10" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="4" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>
'@
    if (Test-Path $Path) { Remove-Item $Path -Force }
    $fs = [IO.File]::Open($Path, 'CreateNew')
    $zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
    $add = { param($name, $content) $e = $zip.CreateEntry($name); $w = New-Object IO.StreamWriter($e.Open(), (New-Object Text.UTF8Encoding($false))); $w.Write($content); $w.Dispose() }
    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    $wbs = ''; $rels = ''; $n = 0
    foreach ($k in $sheets.Keys) { $n++
        $ct += "<Override PartName=""/xl/worksheets/sheet$n.xml"" ContentType=""application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml""/>"
        $wbs += "<sheet name=""$k"" sheetId=""$n"" r:id=""rId$n""/>"
        $rels += "<Relationship Id=""rId$n"" Type=""http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"" Target=""worksheets/sheet$n.xml""/>"
        & $add "xl/worksheets/sheet$n.xml" $sheets[$k] }
    $ct += '</Types>'
    $rels += "<Relationship Id=""rId$($n + 1)"" Type=""http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles"" Target=""styles.xml""/>"
    & $add '[Content_Types].xml' $ct
    & $add '_rels/.rels' '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    & $add 'xl/workbook.xml' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + $wbs + '</sheets></workbook>')
    & $add 'xl/_rels/workbook.xml.rels' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + $rels + '</Relationships>')
    & $add 'xl/styles.xml' $styles
    $zip.Dispose(); $fs.Dispose()
}

# ------------------------------------------------------------------------------------------------ CSV + JSON
function Write-PvCsvReports {
    $sum = Join-Path $Script:Out 'summary.csv'; $tcp = Join-Path $Script:Out 'test_cases.csv'
    if (Test-Path $sum) { Remove-Item $sum }; if (Test-Path $tcp) { Remove-Item $tcp }
    Write-PvCsvRow $sum @('host', 'hostname', 'port', 'proto', 'check', 'status', 'findings', 'notes', 'evidence')
    Write-PvCsvRow $tcp @('host', 'hostname', 'port', 'proto', 'check', 'test_case', 'severity_if_vulnerable', 'result', 'tested_at', 'evidence')
    foreach ($r in $Script:Results) {
        Write-PvCsvRow $sum @($r.host, $r.hostname, $r.port, $r.proto, $r.check, $r.status, (($r.issues | ForEach-Object { "[$($_.severity)] $($_.title)" }) -join ' | '), (@($r.notes) -join ' | '), $r.evidence_png)
        foreach ($t in $r.tests) {
            $st = Get-PvTestStatus $r $t.issue.key
            $ev = $(if ($st -eq 'Not Vulnerable') { $r.safe_pngs[$t.issue.key] } else { $r.issue_pngs[$t.issue.key] })
            $when = ''; if ($t.step -ge 0 -and $t.step -lt $r.steps.Count) { $when = ($r.steps[$t.step].ts -replace 'T', ' ').Substring(0, 19) }
            Write-PvCsvRow $tcp @($r.host, $r.hostname, $r.port, $r.proto, $r.check, $t.issue.title, $t.issue.severity, $st, $when, $ev)
        }
    }
}

function Write-PvJson {
    $svcs = @($Script:Services | ForEach-Object { [ordered]@{ host = $_.host; port = [int]$_.port; proto = $_.proto; name = $_.name; product = $_.product; version = $_.version; tunnel = $_.tunnel; hostname = $_.hostname } })
    $doc = [ordered]@{ meta = $Script:Meta; services = $svcs; results = @($Script:Results) }
    [IO.File]::WriteAllText((Join-Path $Script:Out 'results.json'), ($doc | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))
}
