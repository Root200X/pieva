#!/usr/bin/env bash
# PieVa installer for Kali Linux (also works on Debian/Ubuntu/Parrot)
set -e

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
echo -e "${GREEN}[*] Installing PieVa dependencies...${NC}"

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

$SUDO apt-get update -q
# core tools (available in default Kali repos)
$SUDO apt-get install -y -q \
  python3 python3-pip pipx nmap sslscan openssl ssh-audit smbclient ldap-utils python3-impacket \
  dnsutils onesixtyone snmp curl netcat-traditional nfs-common rpcbind rsync \
  redis-tools postgresql-client dirsearch fonts-firacode fonts-dejavu-core fonts-noto-cjk || true

# heavy/optional web tools
$SUDO apt-get install -y -q nikto nuclei || \
  echo -e "${YELLOW}[!] Some optional web tools (nikto/nuclei) could not be installed${NC}"

# nmap vulners script for the 'cve' check (ships with recent nmap; fetch if missing)
if ! ls /usr/share/nmap/scripts/vulners.nse >/dev/null 2>&1; then
  $SUDO curl -fsSL https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse \
    -o /usr/share/nmap/scripts/vulners.nse && $SUDO nmap --script-updatedb >/dev/null || true
fi

# optional: PowerShell 7, so the PowerShell engine (pieva --mode powershell) also runs on Kali
$SUDO apt-get install -y -q powershell >/dev/null 2>&1 || echo -e "${YELLOW}[!] PowerShell not installed (only needed for --mode powershell)${NC}"

echo -e "${GREEN}[*] Installing PieVa...${NC}"
cd "$(dirname "$0")"
if command -v pipx >/dev/null 2>&1; then
  pipx install --force . && pipx ensurepath >/dev/null 2>&1 || true
  # make it available to sudo as well
  [ -f "$HOME/.local/bin/pieva" ] && $SUDO ln -sf "$HOME/.local/bin/pieva" /usr/local/bin/pieva
else
  $SUDO pip3 install --break-system-packages .
fi

echo -e "${GREEN}[+] Done.${NC} Run:  sudo pieva --check-deps   then   sudo pieva -T scope.txt"
