# PieVa

*by **Root200X** · [github.com/Root200X/pieva](https://github.com/Root200X/pieva)*

**One network Vulnerability Assessment tool for Kali and Windows PowerShell.** It produces terminal-style evidence screenshots (Kali or PowerShell look) and a styled Excel report.

## Two engines, one tool

When you start PieVa, it asks which engine to use:

```
Select scanning engine
  1) Kali       - Kali tools (nmap, sslscan, ssh-audit, smbclient ...), Kali terminal evidence
  2) PowerShell - built-in PowerShell/.NET engine (no tools needed), PowerShell terminal evidence
```

| | Kali engine | PowerShell engine |
|---|---|---|
| Start on Kali | `sudo pieva -T scope.txt` | `sudo pieva -T scope.txt --mode powershell` (needs `sudo apt install powershell`) |
| Start on Windows | `.\pieva.ps1` -> choose 2 (runs Kali inside WSL) | `.\pieva.ps1 -TargetFile scope.txt` (or double-click-friendly `pieva.cmd`) |
| Needs | Kali tools (`install.sh`) | **Nothing.** Windows PowerShell 5.1 (built into Windows 10/11/Server 2016+) or PowerShell 7, no admin |
| Checks | 39 checks, nmap service detection, heavy checks | 22 checks in pure PowerShell (see below) |
| Evidence look (default) | Kali terminal | Windows PowerShell console (black) |
| Output | same folders, `results.json`, CSV, Excel | same, plus an HTML report |

Skip the question with `--mode kali|powershell` (Kali edition) or `-Mode kali|powershell` (`pieva.ps1`). It is not asked when no one is at the keyboard (scripts, scheduled runs).

**Terminal look is your choice in both engines:** `--style kali|powershell` / `-Style kali|powershell`. `pieva --rebuild <run folder> --style powershell` re-renders any finished scan, from either engine, in the other look.

### PowerShell engine (client jump box with only PowerShell)

```powershell
.\pieva.ps1 -TargetFile .\scope.txt -Engagement ENG-2026-001 -Project "ACME Corp"
.\pieva.ps1 -Target 10.10.10.0/24 -Window 22:00-06:00
.\pieva.ps1 -Target 10.0.0.5 -Ports 1-1024 -Fast -Style kali
.\pieva.ps1 -TargetFile .\scope.txt -Ports checks      # only the ports the checks test (fastest)
pieva.cmd -Target 10.0.0.5          # if script execution is blocked by policy
```

- **Discovery:** async TCP connect sweep of all 65,535 ports (SOC-friendly batches by default, `-Fast` to speed up), then TLS/HTTP/banner identification of every open port.
- **Checks:** written natively in PowerShell/.NET, no external tools.
  - **TLS:** raw ClientHello probes for SSLv3/TLS 1.0/1.1, so they're detected even when the jump box itself disables them; expired, expiring, self-signed or untrusted certificate; weak key or signature; hostname mismatch
  - **HTTP** (via built-in `curl.exe`): version disclosure, headers, HSTS, clickjacking, cookies, Host header injection, TRACE, methods, directory listing; CORS
  - **dirsearch-style content discovery** (built-in 150-path wordlist of common and sensitive paths, or `-Wordlist file.txt`; soft-404 detection) plus **directory listing tested on every discovered folder**
  - **SMB** (raw negotiate): SMBv1, signing not required. **RDP** (raw X.224): NLA not enforced. **SSH** (raw KEXINIT): weak algorithms, Terrapin, banner
  - **FTP, SMTP, Telnet/POP3/IMAP, LDAP** (anonymous bind, signing), **DNS** (`nslookup`: recursion, version.bind), **SNMP** (raw, 24 community strings), **MSSQL** (SQL Browser, EOL), **MySQL, Redis, Memcached, Elasticsearch, CouchDB, Docker/Kubernetes, VNC, WinRM**, and version disclosure on any other open port
- **Output:** PowerShell-console PNG screenshots (System.Drawing on Windows) in `findings/` (red box) and `not_vulnerable/` (green box), `PieVa_VA_Report.xlsx` (written natively, no Office needed), `PieVa_VA_Report.html` (PoC console views, opens on the jump box), CSVs, `results.json`, `SOC_notification.txt`, `scan_activity_log.csv`.
- **Not in the PowerShell engine:** NFS/rpcbind, Kerberos user enumeration, IPMI, NTP, TFTP, SIP, rsync, Oracle, PostgreSQL, MongoDB, SMB null session, SMTP open-relay test, and the heavy tools (nikto, nuclei, CVE lookup). Use the Kali engine for those.

PieVa first scans **all 65,535 TCP ports**: a sweep, then service/version detection on the open ports only. Every open port nmap can't identify is then probed for TLS and HTTP, so the web and TLS checks (Host header injection, CORS, TRACE, certificate expired/expiring/self-signed, deprecated TLS, version disclosure) run on non-standard ports too. It discovers open services with nmap, sends each service to the checks that apply (even on non-standard ports), and runs 38 checks with the tools already on Kali. For every finding it produces:

- **A Kali-style PNG screenshot** of the real command and output, with the `┌──(kali㉿kali)-[~]` prompt and a red box around the proof line. Each finding gets its own clean screenshot.
- **Natural-looking terminal:** tools keep their real Kali colours (sslscan, ssh-audit). When output is too long for one screen, the screenshot shows the command filtered the way a tester would, with `| grep -iE '...'` and grep's red match highlighting. It never shows "lines omitted" markers. Kali's default font (Fira Code) is used when installed.
- **Real time on every screenshot:** a thin top bar shows the clock at the real local time that command finished (for example `13:37`). Checks run at different moments, so the times differ naturally from one screenshot to the next.
- **A plain-text evidence file** with the full raw output
- **One row in the Excel report**, with severity, CVSS, affected hosts, description and remediation

For every test case that comes back **not vulnerable**, PieVa also saves a **PoC screenshot with a green box** on the proof line (for example `Message signing enabled and required`, `NOAUTH Authentication required`, `TLSv1.2 not vulnerable to heartbleed`). The Excel report gets a **Test Cases** sheet (every host × test case → Vulnerable / Not Vulnerable / Manual Verification) and a **Not Vulnerable** sheet.

> For authorised security testing only. Only scan systems you have written permission to test.

---

## Requirements

You don't need to install anything by hand: **`install.sh` (Kali) installs PieVa and every requirement in one go**, and `sudo pieva --setup` does the same for an existing install. Already-installed tools are skipped, so re-running is safe.

| Group | What gets installed |
|---|---|
| Python (automatic) | `rich`, `openpyxl`, `Pillow`, `fonttools` |
| Port scanners | `nmap`, **`rustscan`**, **`naabu`**, **`masscan`** (fast sweep; nmap still confirms every port) |
| Protocol checks | `sslscan`, `openssl`, `ssh-audit`, `smbclient`, `python3-impacket`, `ldap-utils`, `dnsutils`, `onesixtyone`, `snmp`, `curl`, `netcat-traditional`, `nfs-common`, `rpcbind`, `rsync`, `redis-tools`, `postgresql-client` |
| Web | `dirsearch`, `nikto`, `nuclei` (+ templates), nmap `vulners.nse` |
| PowerShell engine on Kali | `powershell` (pwsh 7) |
| Screenshot fonts | `fonts-firacode`, `fonts-dejavu-core`, `fonts-noto-cjk` |

Anything not in the distro's apt repos (for example RustScan, naabu or nuclei on Ubuntu) is downloaded from the tool's official GitHub release. If a tool still can't be installed, only the checks that need it are affected: they show as ERROR with an install hint, and the scan keeps running.

The interactive `pieva` also checks at start and offers to install anything missing.

## Installation

### Kali Linux (both engines): one command installs everything

```bash
git clone https://github.com/Root200X/pieva.git
cd pieva
sudo bash install.sh         # PieVa + every tool + fonts + PowerShell 7

pieva --check-deps           # everything should show "found"
sudo timedatectl set-timezone Asia/Kolkata    # once: screenshot clocks use local time
sudo pieva -T scope.txt      # asks: engine (Kali / PowerShell), then port coverage (full / check ports)
```

Already installed with pipx or pip? `sudo pieva --setup` installs all external tools.
To update, run `git pull && sudo bash install.sh`.

### Windows (PowerShell engine; nothing to install)

1. Copy **`pieva.ps1`**, **`pieva.cmd`** and **`install.ps1`** to the jump box (any folder).
2. Optional: install it for your user (no admin). This unblocks the files, checks the built-in requirements and adds `pieva` to your PATH:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

3. Run it:

```powershell
.\pieva.ps1 -TargetFile .\scope.txt -Engagement ENG-2026-001 -Project "ACME Corp"
```

4. If Windows blocks the script ("running scripts is disabled on this system"), use either:

```powershell
powershell -ExecutionPolicy Bypass -File .\pieva.ps1 -TargetFile .\scope.txt
.\pieva.cmd -TargetFile .\scope.txt
```

No admin rights, Python, nmap or Office needed: it uses Windows PowerShell 5.1 (built into Windows 10/11/Server 2016+), .NET, `curl.exe` and `nslookup`, which ship with Windows.

Optional extras on Windows:
- **Real dirsearch** instead of the built-in discovery: `pip install dirsearch`, if Python is allowed on the box.
- **Kali engine from PowerShell** (choose 2 at the prompt): `wsl --install -d kali-linux`, then inside Kali run `./install.sh`.

### PowerShell 7 on Kali (to run `pieva.ps1` directly)

`install.sh` already installs it. Manually: `sudo apt install -y powershell`, then `pwsh ./pieva.ps1 -Target 10.0.0.5`, or `sudo pieva --mode powershell -t 10.0.0.5`.

## Port coverage and speed (large scopes, 40+ IPs)

At start PieVa asks how many ports to scan:

```
Port coverage
  1) Full scan    - all 65535 TCP ports (complete, slower on big scopes)
  2) Check ports  - only the 80 ports PieVa's checks test (fastest: SMB, RDP, SSH, TLS, web, DBs ...)
  3) Top 1000     - nmap top 1000 + check ports
```

Non-interactive: `--profile full|checks|standard|quick` (Kali) or `-Ports all|checks|top1000|<list>` (PowerShell).

**How the Kali engine stays fast:**

1. **Ping sweep first.** Dead hosts are skipped (`live_hosts.txt` / `not_live_hosts.txt`). If no host answers, PieVa asks whether to scan them all anyway.
2. **Fast port sweep.** `--scanner auto` (the default) picks the fastest installed scanner: RustScan, then naabu, then masscan (root), then nmap. You can force one with `--scanner rustscan|naabu|masscan|nmap`.
3. **nmap confirms every port.** Each port the fast scanner reports is re-checked with `nmap -sV` on that host, several hosts in parallel. A port nmap does not see as open is dropped and listed in `discovery/phase1_unconfirmed_ports.txt`, so fast scanners add speed without adding false positives. A host that answers on more than 1000 ports (a firewall or SYN proxy) is reduced to the real service ports.
4. **Fair rate budget.** In SOC mode the rate is about 300 packets/s per active host (max 10,000/s in total). Each host sees a low rate, but 40 hosts are not crawled through at 300 packets/s overall, which would take about 2.5 hours for a full sweep. `--fast` removes the cap. `--max-rate N` sets a fixed total rate.
5. **No silent empty results.** If the fast scanner finds nothing, nmap double-checks the top ports. If there are still 0 open ports, PieVa explains the likely causes instead of showing a menu where every check says `Targets 0`.

**Checks scale with the scope too.** In SOC mode about one check runs per 8 live hosts in parallel (between 3 and 16 workers). Each host still sees roughly one check at a time, but 100 hosts are no longer worked through 3 at a time. nmap `-sV` confirmation also runs on several hosts in parallel.

Approximate discovery times for **100 live hosts**:

| Coverage | SOC mode (default) | `--fast` |
|---|---|---|
| Check ports (`--profile checks`, 80 ports) | under 1 minute | seconds |
| Top 1000 (`--profile standard`) | about 1–2 minutes | under 1 minute |
| Full 65,535 ports | about 11 minutes (10,000 packets/s total) | a few minutes (RustScan, 15,000 sockets) |

v1.8 needed about 6 hours for a full sweep of 100 hosts, because it held all of them to 300 packets/s in total.

**Recommended for 100+ IPs:** run a full scan with choice 1, or `--profile checks` when time is short. Run with `sudo`. For very large ranges on a LAN, `--scanner masscan` is the fastest option (stateless; nmap still confirms every port).

> **Why did every check show `Targets 0`?** Checks only run against open services. `Targets 0` everywhere means discovery found no open ports. Usually the hosts didn't answer ping and were skipped (re-run with `--no-ping`), a firewall dropped the probes, or the scan was stopped early. PieVa 1.9 says this directly and offers to rescan.

## Host discovery (ping): active / not active

Before port scanning, PieVa pings every target (ICMP echo/timestamp plus TCP ping to ports 22, 80, 135, 139, 443, 445, 3389 and 8080, so hosts that block ICMP are still found). It writes:

- `live_hosts.txt`: active hosts (one per line)
- `not_live_hosts.txt`: hosts that did not respond
- `host_status.csv`: ip, status and the reason (e.g. `echo-reply`, `TCP 445 open`, `reset`)

Only active hosts are port-scanned. Options:

| Kali | PowerShell | Effect |
|---|---|---|
| `--ping-only` | `-PingOnly` | only produce the two host lists, then exit |
| `--no-ping` | `-NoPing` | skip ping and scan every target (for networks that drop all probes) |

The Excel Summary sheet shows active / not active counts.

## Long-running checks run in the background

dirsearch (and nikto, nuclei and the CVE lookup with `--heavy`) start as soon as discovery finishes and run in a **background pool / background PowerShell processes**, while every other check continues. Their results are merged into the same report at the end. If dirsearch is missing or cannot talk to a service (e.g. legacy TLS / weak keys), PieVa falls back to built-in content discovery (a `curl` loop over a 150-path wordlist) automatically.

## Quick start

```bash
sudo pieva -T scope.txt                         # interactive menu (recommended)
sudo pieva -t 10.10.10.0/24 -m all              # run every standard check, no menu
sudo pieva -T scope.txt -m all --heavy          # + nikto, nuclei, CVE lookup
sudo pieva -T scope.txt -m all --fast           # SOC-friendly mode off (full speed)
pieva -t app.example.com -m tls,http,cors       # web-only
sudo pieva -T scope.txt --profile standard      # top-1000 ports instead of all 65535 (faster)
sudo pieva -T dc.txt -m smb,ldap,rpc,kerberos --domain corp.local
pieva --rebuild pieva_results/run_20261203_181000 --prompt kali@kali   # re-render evidence/report
pieva --list-checks
```

Run with **sudo** to get SYN scanning and UDP discovery (DNS, SNMP, NTP, IPMI, TFTP, SIP). Without root, PieVa uses TCP connect scans and sends UDP probes straight to the default ports.

Targets can be IPs, hostnames, CIDR ranges (`10.0.0.0/24`), IP ranges (`10.0.0.1-50`), `host:port` or URLs. Hostnames are kept for TLS SNI, certificate hostname matching and HTTP Host headers.

## SOC-friendly mode (default)

PieVa runs **SOC-friendly by default**. Add `--fast` for full speed in labs or when the client allows it.

```bash
sudo pieva -T scope.txt -m all --engagement ENG-2026-001 --project "ACME Corp" --window 22:00-06:00
sudo pieva -T scope.txt -m all --fast          # no rate cap, more workers, no delays
```

| Feature | What it does |
|---|---|
| **SOC notice** | `SOC_notification.txt` (written on every default run): engagement ID, your source IP(s), User-Agent, targets, approved window, scan profile and expected detections. Send it to the client SOC before you start. |
| **Identifiable traffic** | Every HTTP probe (curl, nuclei, nikto, dirsearch) carries `User-Agent: PieVa-VAPT/<engagement>`, so the SOC can match or whitelist it in Sentinel / SIEM. |
| **Activity log** | `scan_activity_log.csv`: start/finish time, source IP, target, port, check and the exact command for every probe, including nmap discovery. Use it to correlate alerts. (Always written, even without `--soc-friendly`.) |
| **Low impact** | nmap `-T3`, about 300 packets/s per host (max 10,000/s in total), only 3 checks in parallel, 1 s pause before each check, gentler nuclei/dirsearch rates. Heavy checks stay off unless you ask for them. |
| **Scan window** | `--window 22:00-06:00` (overnight windows work). PieVa waits for the window to open and pauses checks outside it. |

Tune it with `--max-rate`, `--probe-delay`, `-w` and `--user-agent`. At the default 300 packets/s, the full 65,535-port sweep takes about 4 minutes per host. The Excel Summary sheet records the engagement ID, scan mode, source IP(s), User-Agent and window.

## Checks

| Check | Ports | What it tests |
|---|---|---|
| `tls` | 443, 8443, 465, 636, 993, 995, 3389, 5986, STARTTLS 21/25/110/143/389/587 … + any TLS service | SSLv2/3, TLS 1.0/1.1, weak ciphers (RC4/3DES/NULL/EXPORT/anon), weak key/signature, weak DH, expired, expiring within 30 days, self-signed/untrusted chain, hostname mismatch, Heartbleed, insecure renegotiation, compression |
| `ssh` | 22 + any ssh | Weak kex/cipher/MAC/host key (ssh-audit), Terrapin CVE-2023-48795, version CVEs, banner disclosure |
| `smb` | 445/139 | SMBv1, signing not required, null session share listing, MS17-010 |
| `rpc` | 135 | Anonymous endpoint mapper, Print Spooler (MS-RPRN), PetitPotam (MS-EFSR) |
| `ldap` | 389/3268 | Anonymous bind with directory read, LDAP signing not required (AD) |
| `rdp` | 3389 | NLA not enforced, weak RDP encryption, MS12-020, NTLM domain info leak |
| `winrm` | 5985/5986 | WinRM over HTTP, Basic auth over HTTP |
| `kerberos` | 88 | User enumeration (`--domain` required) |
| `mssql` | 1433 | Version/instance disclosure, empty `sa` password, end-of-life version, NTLM info |
| `dns` | UDP 53 | Open recursion, version.bind disclosure, zone transfer (`--domain`) |
| `snmp` | UDP 161 | Default/weak community strings (+ snmpwalk proof) |
| `ftp` | 21 + any ftp | Anonymous login, anonymous write, no AUTH TLS, banner version |
| `smtp` | 25/587/2525 | Open relay, VRFY/EXPN, no STARTTLS, AUTH before TLS, banner, NTLM info |
| `cleartext` | 23/110/143/512-514 | Telnet, POP3/IMAP without STARTTLS, rlogin/rsh/rexec |
| `nfs` / `rpcbind` | 2049 / 111 | World-readable exports, export disclosure, portmapper disclosure |
| `vnc` / `x11` | 5900 / 6000 | No-auth VNC, RealVNC auth bypass, open X11 |
| `ipmi` | UDP 623 | Cipher zero bypass, RAKP hash disclosure |
| `ntp` | UDP 123 | monlist amplification, mode 6 information disclosure |
| `tftp` / `sip` | UDP 69 / 5060 | Unauthenticated file retrieval / User-Agent disclosure |
| `rsync` | 873 | Anonymous module listing and read access |
| `mysql` / `postgres` / `oracle` | 3306 / 5432 / 1521 | Empty passwords, trust auth, version disclosure |
| `redis` / `mongodb` / `elasticsearch` / `memcached` / `couchdb` | 6379 / 27017 / 9200 / 11211 / 5984 | Unauthenticated access |
| `containers` | 2375/2376/6443/10250/10255/2379 | Docker API, Kubernetes anonymous API, kubelet, etcd |
| `version` | **any other open port** | Service version disclosure from nmap `-sV` for every open TCP/UDP port that no protocol check covers |
| `http` | any web port (non-standard and unknown ports are probed for HTTP automatically) | Version disclosure, missing security headers, HSTS, clickjacking, cookie flags, Host header injection, TRACE, PUT/DELETE/WebDAV, directory listing, login form over HTTP |
| `cors` | any web port | Arbitrary origin reflection (with/without credentials), `null` origin |
| `dirsearch` | web | Content discovery (polite in SOC mode: 5 threads, 0.1 s delay), sensitive file detection, **directory listing tested on every discovered folder** (`curl … \| grep 'Index of'` PoC) |
| `nikto` *(heavy)* | web | Nikto findings (manual verification) |
| `nuclei` *(heavy)* | web | Nuclei CVE / misconfiguration templates |
| `cve` *(heavy)* | all open TCP | nmap `vulners` CVE lookup on service versions |

Every command's start and finish time is saved in the evidence `.txt` files, and the Excel **Host Results** and **Test Cases** sheets have a **Tested At** column. The clock uses the scanner machine's local timezone, so set the Kali timezone correctly first (`sudo timedatectl set-timezone Asia/Kolkata`).

Results are tagged **VULNERABLE**, **MANUAL_VERIFICATION** (yellow box: version-based or needs confirmation), **SAFE**, **N/A** or **ERROR**.

## Output

```
pieva_results/run_YYYYMMDD_HHMMSS/
├── PieVa_VA_Report.xlsx      # Summary, Findings, Host Results, Services sheets
├── summary.csv               # one row per host/port/check
├── test_cases.csv            # one row per host x test case (Vulnerable / Not Vulnerable / Manual) + tested_at
├── results.json              # everything (used by --rebuild)
├── live_hosts.txt            # active hosts (ping)
├── not_live_hosts.txt        # hosts that did not respond
├── host_status.csv           # ip, status, reason
├── scan_activity_log.csv     # every command with timestamps + source IP (SOC correlation)
├── SOC_notification.txt      # with --soc-friendly / --engagement
├── findings/<Severity_Title>/<host_port>_<check>.png   # one clean screenshot per finding (red box)
├── not_vulnerable/<Test_Case>/<host_port>_<check>.png  # PoC for clean results (green box)
├── checks/<check>/<host_port>.png / .txt               # full per-check evidence
└── discovery/nmap_tcp_allports.xml (phase 1), nmap_tcp.xml (phase 2 -sV), nmap_udp.xml …
```

The screenshot prompt uses your real `user@host` (for example `kali@kali`, or `root@kali` under sudo). Change it with `--prompt kali@kali`.

## Useful options

| Option | Purpose |
|---|---|
| `--profile full\|checks\|standard\|quick` | all 65535 TCP ports (default) / only the check ports (fastest) / top-1000 / top-100 (+ all check ports) |
| `--scanner auto\|rustscan\|naabu\|masscan\|nmap` | port sweep tool (default auto = fastest installed; nmap always confirms) |
| `--min-rate 3000`, `--max-rate 8000` | sweep speed (packets/s, total) |
| `--dirsearch-time 300` | max seconds of dirsearch per web URL |
| `--setup` | install every external tool, then exit |
| `-p 22,80,8000-8100` | explicit TCP ports |
| `--nmap-xml scan.xml` | reuse an existing nmap scan, no rescan |
| `--engine connect` | pure-Python discovery when nmap is unavailable |
| `--http-ports`, `--cors-ports`, `--dirsearch-ports` | control web check scope |
| `--domain corp.local` | Kerberos enum + DNS AXFR |
| `-w 16`, `--timeout 90` | concurrency and per-command timeout |
| `--project "Client Q4 VAPT"` | name shown on the report |
| `--no-png` | skip screenshots (faster) |
| `--no-safe-png` | keep vulnerable screenshots but skip not-vulnerable PoCs |
| `--clock-format "%d %b %Y  %H:%M"` | change the clock format (default `%H:%M`, time only) |
| `--no-clock` | screenshots without the clock bar |

Press **Ctrl-C** during a run to stop and keep partial results. The menu returns to the same targets so you can run more checks.

## Adding a new check

Create a class in `pieva/checks/` (any module imported in `checks/__init__.py`):

```python
from .base import Check, issue, register

MY_ISSUE = issue("my_key", "My Finding Title", "Medium", 5.3, "Description...", "Remediation...")

@register
class MyCheck(Check):
    name = "mycheck"; title = "What it tests"; ports = (1234,); services = ("myservice",); tools = ("nmap",)
    def run(self, ctx, svc):
        out = ctx.nmap("-sV --script my-script").output      # recorded as evidence automatically
        ctx.result.tested(MY_ISSUE, r"NOT VULNERABLE")    # test case performed; regex -> green box if safe
        if "VULNERABLE" in out and "NOT VULNERABLE" not in out:
            ctx.result.add(MY_ISSUE, r"VULNERABLE")           # regex -> red box in the screenshot
```

## Tests

```bash
python3 tests/test_parsers.py   # offline parser tests with realistic tool output
```

License: MIT · Author: **Root200X**
