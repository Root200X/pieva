#!/bin/bash
# assemble pieva.ps1 from parts + generated catalog
cd "$(dirname "$0")"
cat part1_core.ps1 part2_net.ps1 part3_checks.ps1 part4_checks2.ps1 part4b_dirsearch.ps1 part5_report.ps1 part6_main.ps1 > /tmp/pieva_noc.ps1
python3 - <<'PY'
s=open('/tmp/pieva_noc.ps1').read()
s=s.replace('#@@CATALOG@@', open('catalog.ps1.part').read())
open('../pieva.ps1','w',encoding='utf-8-sig').write(s)
open('../pieva/data/pieva.ps1','w',encoding='utf-8-sig').write(s)
PY
pwsh -NoLogo -NoProfile -Command '$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path ../pieva.ps1),[ref]$null,[ref]$e); if($e){$e|%{ "{0}:{1} {2}" -f $_.Extent.StartLineNumber,$_.Extent.StartColumnNumber,$_.Message }} else {"PARSE OK"}'
