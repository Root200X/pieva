#!/usr/bin/env bash
# PieVa installer for Kali Linux (also Debian / Ubuntu / Parrot)
# Installs PieVa AND every requirement in one go:
#   nmap, rustscan, naabu, masscan, sslscan, ssh-audit, smbclient, impacket, ldap-utils, dnsutils, snmp tools,
#   dirsearch, nikto, nuclei (+ templates), nmap vulners script, PowerShell 7, Fira Code font, Python libraries.
# Author: Root200X - https://github.com/Root200X/pieva
#
#   git clone https://github.com/Root200X/pieva.git && cd pieva && sudo bash install.sh
set -e
GREEN='\033[0;32m'; NC='\033[0m'
cd "$(dirname "$0")"

if [ "$(id -u)" -ne 0 ]; then
  exec sudo -E bash "$0" "$@"
fi

# 1) every external tool
bash pieva/data/install_deps.sh

# 2) PieVa itself + Python libraries (rich, openpyxl, Pillow, fonttools)
echo -e "${GREEN}[*] Installing PieVa (Python package)...${NC}"
if command -v pipx >/dev/null 2>&1; then
  PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install --force . >/dev/null
else
  pip3 install --break-system-packages --upgrade . >/dev/null 2>&1 || pip3 install --upgrade .
fi
chmod +x pieva/data/install_deps.sh install.sh 2>/dev/null || true

echo
pieva --version
echo -e "${GREEN}[+] PieVa and all requirements installed.${NC}"
echo "    Check:  pieva --check-deps"
echo "    Scan:   sudo pieva -T scope.txt          (sudo = SYN scans + UDP)"
