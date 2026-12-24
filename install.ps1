# PieVa installer for Windows (jump boxes with only PowerShell)
# Author: Root200X - https://github.com/Root200X/pieva
#
# The PowerShell engine needs NO extra tools: it uses only built-in PowerShell 5.1+/.NET (curl.exe / nslookup
# ship with Windows 10/11 and Server 2019+). This script copies PieVa into your profile, unblocks it and
# adds it to your PATH - no admin rights needed.
#
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#   (optional)  -WithPython   also installs Python + the Kali-engine package if Python/pip is available
param([string]$Dest = "$env:LOCALAPPDATA\PieVa", [switch]$WithPython)

$ErrorActionPreference = 'Stop'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "[*] Installing PieVa to $Dest" -ForegroundColor Green
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
foreach ($f in 'pieva.ps1', 'pieva.cmd', 'README.md', 'LICENSE') {
    if (Test-Path (Join-Path $src $f)) { Copy-Item (Join-Path $src $f) $Dest -Force }
}
Get-ChildItem $Dest -File | Unblock-File -ErrorAction SilentlyContinue

# requirements check (all built in; reported so the tester knows what each check will use)
$req = [ordered]@{
    'PowerShell 5.1+' = ($PSVersionTable.PSVersion.Major -ge 5)
    '.NET TLS/sockets' = $true
    'curl.exe (HTTP checks)' = [bool](Get-Command curl.exe -ErrorAction SilentlyContinue)
    'nslookup (DNS checks)' = [bool](Get-Command nslookup -ErrorAction SilentlyContinue)
}
foreach ($k in $req.Keys) {
    $ok = $req[$k]
    Write-Host ("    {0,-26} {1}" -f $k, $(if ($ok) { 'found' } else { 'missing' })) -ForegroundColor $(if ($ok) { 'Green' } else { 'Yellow' })
}
if (-not $req['curl.exe (HTTP checks)']) {
    Write-Host "[!] curl.exe missing: HTTP checks use the built-in .NET curl emulation." -ForegroundColor Yellow
}

# add to the user PATH (no admin)
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $Dest) {
    [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ";$Dest"), 'User')
    $env:Path += ";$Dest"
    Write-Host "[+] Added $Dest to your PATH (open a new console to use 'pieva')" -ForegroundColor Green
}

if ($WithPython) {
    $py = Get-Command py, python -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($py) {
        & $py.Source -m pip install --user --upgrade $src
    } else {
        Write-Host "[!] Python not found - skipped the Kali-engine package (not needed for the PowerShell engine)." -ForegroundColor Yellow
    }
}
Write-Host "[+] Done. Run:  pieva -Target 10.10.10.0/24      (or: pieva.cmd -TargetFile scope.txt)" -ForegroundColor Green
