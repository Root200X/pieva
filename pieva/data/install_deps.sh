#!/usr/bin/env bash
# PieVa - installs EVERY external tool PieVa uses (Kali / Debian / Ubuntu / Parrot).
# Run as root (sudo). Safe to re-run: already-installed tools are skipped.
# Author: Root200X - https://github.com/Root200X/pieva
set -u
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[+]${NC} $*"; }
info() { echo -e "${GREEN}[*]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }

if [ "$(id -u)" -ne 0 ]; then
  exec sudo -E bash "$0" "$@"
fi
export DEBIAN_FRONTEND=noninteractive
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
have() { command -v "$1" >/dev/null 2>&1; }

info "Updating package lists"
apt-get update -q >/dev/null 2>&1 || warn "apt-get update failed (offline?) - continuing"

# package -> command it provides (installed one by one so one missing package never blocks the rest)
PKGS=(
  "python3:python3" "python3-pip:pip3" "pipx:pipx" "git:git" "curl:curl" "unzip:unzip" "libpcap0.8:"
  "nmap:nmap" "masscan:masscan" "sslscan:sslscan" "openssl:openssl" "ssh-audit:ssh-audit"
  "smbclient:smbclient" "ldap-utils:ldapsearch" "python3-impacket:impacket-rpcdump" "dnsutils:dig"
  "onesixtyone:onesixtyone" "snmp:snmpwalk" "netcat-traditional:nc" "nfs-common:showmount" "rpcbind:rpcinfo"
  "rsync:rsync" "redis-tools:redis-cli" "postgresql-client:psql" "dirsearch:dirsearch"
  "nikto:nikto" "nuclei:nuclei" "rustscan:rustscan" "naabu:naabu" "powershell:pwsh"
  "fonts-firacode:" "fonts-dejavu-core:" "fonts-noto-cjk:"
)
for entry in "${PKGS[@]}"; do
  pkg="${entry%%:*}"; cmd="${entry#*:}"
  if [ -n "$cmd" ] && have "$cmd"; then ok "$pkg already installed"; continue; fi
  if dpkg -s "$pkg" >/dev/null 2>&1; then ok "$pkg already installed"; continue; fi
  if apt-get install -y -q "$pkg" >/dev/null 2>&1; then ok "$pkg installed"; else warn "$pkg not in apt repos - trying fallback"; fi
done

# impacket's rpcdump name differs between distros
if ! have rpcdump.py && ! have impacket-rpcdump; then
  pip3 install -q --break-system-packages impacket >/dev/null 2>&1 || pip3 install -q impacket >/dev/null 2>&1 || true
fi

# ---- fallbacks from the official GitHub releases (for non-Kali distros)
if ! have rustscan; then
  info "RustScan: installing the release .deb"
  if [ "$ARCH" = "amd64" ] && curl -fsSL -o "$TMP/rs.deb" \
       https://github.com/RustScan/RustScan/releases/download/2.3.0/rustscan_2.3.0_amd64.deb; then
    dpkg -i "$TMP/rs.deb" >/dev/null 2>&1 && ok "rustscan installed" || warn "rustscan .deb failed"
  elif have cargo; then
    cargo install rustscan >/dev/null 2>&1 && ln -sf "$HOME/.cargo/bin/rustscan" /usr/local/bin/rustscan && ok "rustscan installed (cargo)"
  else
    warn "rustscan not installed (PieVa falls back to naabu / masscan / nmap automatically)"
  fi
fi
pd_install() {   # projectdiscovery tools: naabu / nuclei
  local tool="$1" ver="$2"
  have "$tool" && return 0
  info "$tool: installing release v$ver"
  local a="amd64"; [ "$ARCH" = "arm64" ] && a="arm64"
  if curl -fsSL -o "$TMP/$tool.zip" \
       "https://github.com/projectdiscovery/$tool/releases/download/v$ver/${tool}_${ver}_linux_${a}.zip" &&
     unzip -o -q "$TMP/$tool.zip" "$tool" -d /usr/local/bin/; then
    chmod +x "/usr/local/bin/$tool"; ok "$tool installed"
  else
    warn "$tool not installed"
  fi
}
pd_install naabu 2.3.3
pd_install nuclei 3.3.7
if ! have dirsearch; then
  pip3 install -q --break-system-packages dirsearch >/dev/null 2>&1 || pipx install dirsearch >/dev/null 2>&1 || true
  have dirsearch && ok "dirsearch installed (pip)" || warn "dirsearch not installed (PieVa uses its built-in curl discovery)"
fi
if ! have ssh-audit; then
  pip3 install -q --break-system-packages ssh-audit >/dev/null 2>&1 || true
fi

# nmap vulners script for the 'cve' check
if have nmap && ! ls /usr/share/nmap/scripts/vulners.nse >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse \
    -o /usr/share/nmap/scripts/vulners.nse && nmap --script-updatedb >/dev/null 2>&1 && ok "vulners.nse installed"
fi
# nuclei templates (first run downloads them; do it now so scans start immediately)
have nuclei && (nuclei -update-templates -silent >/dev/null 2>&1 || true)
# masscan / naabu SYN mode need raw sockets: allow them for non-root users too
for b in nmap masscan naabu; do
  p="$(command -v $b 2>/dev/null)" && setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$p")" 2>/dev/null || true
done

echo
missing=""
for c in nmap rustscan naabu masscan sslscan openssl ssh-audit smbclient ldapsearch dig onesixtyone snmpwalk curl nc \
         showmount rpcinfo rsync redis-cli psql dirsearch nikto nuclei pwsh; do
  have "$c" || missing="$missing $c"
done
if [ -z "$missing" ]; then ok "All PieVa tools are installed."; else warn "Still missing:$missing (the related checks show as ERROR with an install hint)"; fi
