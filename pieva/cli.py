"""PieVa command line interface and interactive menu."""
from __future__ import annotations

import argparse
import getpass
import os
import shutil
import subprocess
import socket
import sys
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from rich import box
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.markup import escape

from . import __version__
from .checks import REGISTRY
from .discovery import (SCANNERS, connect_discover, enrich_services, nmap_discover, parse_nmap_xml, parse_port_spec,
                        pick_scanner, top_ports)
from .engine import APT_HINT, PartialResults, eligible_counts, execute, missing_tools, plan
from .evidence import render_png, write_txt
from .models import Result, Service, Status
from .report import load_json, test_case_rows, write_csv, write_json, write_test_cases_csv, write_xlsx
from .runner import Settings, _which_cache, which
from .targets import load_target_file, parse_targets

console = Console(highlight=False)

BANNER = r"""[bold blue]
   ____  _      __     __
  |  _ \(_) ___ \ \   / /_ _
  | |_) | |/ _ \ \ \ / / _` |
  |  __/| |  __/  \ V / (_| |
  |_|   |_|\___|   \_/ \__,_|[/bold blue]
[green]  Kali-native Network VA scanner[/green]  [dim]v{ver}  by Root200X[/dim]
[dim]  Evidence screenshots • Excel report • {n} checks[/dim]
[yellow]  For authorised security testing only.[/yellow]
"""

PROFILES = {"full": 65535, "checks": 0, "standard": 1000, "quick": 100}
STATUS_STYLE = {"VULNERABLE": "bold red", "MANUAL_VERIFICATION": "bold yellow", "SAFE": "green",
                "N/A": "dim", "ERROR": "magenta"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pieva", description="PieVa - Kali-native network vulnerability assessment "
                                "scanner with Kali-terminal evidence screenshots and Excel reporting.",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Examples:\n"
                                       "  sudo pieva -T scope.txt                     interactive\n"
                                       "  sudo pieva -t 10.10.10.0/24 -m all          run all standard checks\n"
                                       "  sudo pieva -T scope.txt -m all --heavy      include dirsearch/nikto/nuclei/CVE\n"
                                       "  pieva -t app.example.com -m tls,http,cors   web-only checks\n"
                                       "  pieva --rebuild pieva_results/run_20261203_1810   regenerate report\n")
    g = p.add_argument_group("targets")
    g.add_argument("-t", "--target", action="append", default=[], help="IP, host, CIDR, range or host:port (repeatable)")
    g.add_argument("-T", "--targets", help="file with one target per line")
    g = p.add_argument_group("discovery")
    g.add_argument("--profile", choices=list(PROFILES), default=None,
                   help="port coverage: full = all 65535 TCP ports (default) | checks = only the ports PieVa's checks "
                        "test (~80, fastest) | standard = top1000 + check ports | quick = top100 + check ports. "
                        "Interactive runs ask at start")
    g.add_argument("--min-rate", type=int, default=1500, help="nmap --min-rate for the full-port sweep (default 1500)")
    g.add_argument("-p", "--ports", help="explicit TCP port list (e.g. 22,80,443,8000-8100 or '-' for all)")
    g.add_argument("--udp-ports", help="explicit UDP port list (default: ports used by UDP checks)")
    g.add_argument("--no-udp", action="store_true", help="skip UDP discovery and UDP checks")
    g.add_argument("--scanner", choices=list(SCANNERS), default="auto",
                   help="port sweep (phase 1): auto = fastest installed (rustscan > naabu > masscan > nmap). "
                        "Every open port is then confirmed + fingerprinted by nmap -sV, so fast scanners add no false positives")
    g.add_argument("--engine", choices=["nmap", "connect"], default="nmap",
                   help="discovery engine: nmap (default) or connect (pure-Python, check ports only, no nmap)")
    g.add_argument("--nmap-xml", help="reuse an existing nmap XML instead of scanning")
    g.add_argument("--no-ping", action="store_true",
                   help="skip host discovery and treat every target as active (scan all, like nmap -Pn)")
    g.add_argument("--ping-only", action="store_true",
                   help="only run host discovery: write live_hosts.txt / not_live_hosts.txt and exit")
    g.add_argument("--timing", default="4", choices=list("012345"), help="nmap timing template (default 4)")
    g = p.add_argument_group("checks")
    g.add_argument("-m", "--modes", help="comma-separated checks to run non-interactively, 'all' or 'all+heavy'")
    g.add_argument("--heavy", action="store_true", help="include heavy checks (dirsearch, nikto, nuclei, cve) in 'all'")
    g.add_argument("--domain", default="", help="AD/DNS domain (enables Kerberos user enum and DNS AXFR)")
    g.add_argument("--http-ports", help="extra ports to treat as HTTP")
    g.add_argument("--cors-ports", help="restrict CORS check to these ports")
    g.add_argument("--dirsearch-ports", help="restrict dirsearch to these ports")
    g.add_argument("--wordlist", default="", help="wordlist for dirsearch")
    g.add_argument("--dirsearch-time", type=int, default=300, help="max seconds of dirsearch per web URL (default 300)")
    g.add_argument("--snmp-communities", default="", help="community strings file for SNMP")
    g.add_argument("-w", "--workers", type=int, default=0, help="parallel workers (default: auto)")
    g.add_argument("--timeout", type=int, default=60, help="per-command timeout in seconds (default 60)")
    g = p.add_argument_group("SOC-friendly (authorised VA)")
    g.add_argument("--soc-friendly", action="store_true", default=True,
                   help="DEFAULT: low-impact, easy-to-identify scanning (rate limits, 3 workers, 1s between checks, "
                        "PieVa-VAPT User-Agent, SOC notice + activity log)")
    g.add_argument("--fast", action="store_true",
                   help="turn SOC-friendly mode off: full speed (no rate cap, more workers, no delay between checks)")
    g.add_argument("--engagement", default="", help="engagement / ticket ID shown in the User-Agent and SOC notice")
    g.add_argument("--user-agent", default="", help="custom HTTP User-Agent (default with --soc-friendly: PieVa-VAPT/<engagement>)")
    g.add_argument("--window", default="", help="approved scan window, e.g. 22:00-06:00 (pauses outside it)")
    g.add_argument("--max-rate", type=int, default=0,
                   help="total packets/s for the port sweep (default SOC: 300 per active host, max 5000; --fast: no cap)")
    g.add_argument("--probe-delay", type=float, default=0.0, help="seconds to wait before each check (1.0 with --soc-friendly)")
    g = p.add_argument_group("output")
    g.add_argument("-o", "--output", default="pieva_results", help="results folder (default pieva_results)")
    g.add_argument("--no-run-id", action="store_true", help="write directly into --output (no timestamped subfolder)")
    g.add_argument("--project", default="", help="client / project name for the report")
    g.add_argument("--prompt", default="", help="terminal prompt identity for screenshots, e.g. kali@kali (default: current user@host)")
    g.add_argument("--no-png", action="store_true", help="skip PNG evidence rendering")
    g.add_argument("--clock-format", default="%H:%M",
                   help="strftime format of the clock on screenshots (default: '13:35'; e.g. '%%d %%b %%Y  %%H:%%M' to add the date)")
    g.add_argument("--no-clock", action="store_true", help="screenshots without the Kali top panel / clock")
    g.add_argument("--no-safe-png", action="store_true", help="skip not-vulnerable PoC screenshots (green-box proofs)")
    g.add_argument("--style", choices=["kali", "powershell"], default=None,
                   help="terminal look of evidence screenshots (default: follows the scanning engine)")
    g.add_argument("--rebuild", metavar="RUN_DIR", help="re-render evidence and report from a previous run's results.json")
    g = p.add_argument_group("engine")
    g.add_argument("--mode", choices=["ask", "kali", "powershell"], default="ask",
                   help="scanning engine: kali (Kali tools) or powershell (pure PowerShell/.NET engine, pieva.ps1). "
                        "Default: ask at start when run interactively, otherwise kali")
    g = p.add_argument_group("info")
    g.add_argument("--list-checks", action="store_true", help="list all checks and exit")
    g.add_argument("--check-deps", action="store_true", help="show missing Kali tools and exit")
    g.add_argument("--setup", action="store_true",
                   help="install EVERY external tool PieVa uses (nmap, rustscan, naabu, masscan, sslscan, nuclei, "
                        "dirsearch, PowerShell ...) via apt / official releases, then exit")
    g.add_argument("-V", "--version", action="version", version=f"PieVa {__version__}")
    return p


def ports_arg(s: Optional[str]) -> List[int]:
    return parse_port_spec(s) if s else []


# ------------------------------------------------------------------------------------------ info commands
def list_checks() -> None:
    t = Table(title="PieVa checks", box=box.SIMPLE_HEAVY)
    for c in ("Name", "Proto", "Default ports", "Description", "Tools"):
        t.add_column(c)
    for name, chk in sorted(REGISTRY.items(), key=lambda kv: (kv[1].heavy, kv[1].category, kv[0])):
        miss = missing_tools(chk)
        tools = ", ".join(f"[red]{x}[/red]" if x in miss else x for x in chk.tools) or "-"
        ports = ",".join(map(str, chk.ports[:6])) + ("…" if len(chk.ports) > 6 else "")
        t.add_row(f"[bold]{name}[/bold]" + (" [dim](heavy)[/dim]" if chk.heavy else ""), chk.proto,
                  ports or "all open", escape(chk.title), tools)
    console.print(t)


def check_deps() -> int:
    tools = sorted(set(APT_HINT) | {t for c in REGISTRY.values() for t in c.tools})
    t = Table(title="Kali tool dependencies", box=box.SIMPLE)
    t.add_column("Tool")
    t.add_column("Status")
    t.add_column("Package")
    missing = []
    for tool in tools:
        ok = which(tool)
        t.add_row(tool, "[green]found[/green]" if ok else "[red]missing[/red]", APT_HINT.get(tool, tool))
        if not ok:
            missing.append(APT_HINT.get(tool, tool))
    console.print(t)
    if missing:
        console.print(f"\n[yellow]Missing:[/yellow] {' '.join(sorted(set(missing)))}\n"
                      f"Install everything with:  [bold]sudo pieva --setup[/bold]")
    else:
        console.print("[green]All tools present.[/green]")
    return 0


def run_setup() -> int:
    """Install every external tool (bundled pieva/data/install_deps.sh)."""
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "install_deps.sh")
    if not shutil.which("apt-get"):
        console.print("[red]--setup needs apt (Kali / Debian / Ubuntu / Parrot). On Windows use the PowerShell "
                      "engine: it needs no extra tools (install.ps1).[/red]")
        return 2
    cmd = ["bash", script] if os.geteuid() == 0 else ["sudo", "-E", "bash", script]
    console.print(f"[cyan][*][/cyan] Installing all PieVa requirements ({' '.join(cmd)})")
    return subprocess.call(cmd)


def offer_setup() -> None:
    """Interactive runs: if core tools are missing, offer to install everything before scanning."""
    core = ["nmap", "sslscan", "openssl", "curl", "ssh-audit", "smbclient", "dig"]
    miss = [t for t in core if not which(t)]
    fast = any(which(t) for t in ("rustscan", "naabu", "masscan"))
    if not miss and fast:
        return
    if not (sys.stdin.isatty() and shutil.which("apt-get")):
        return
    console.print(f"[yellow][!][/yellow] Missing requirements: {', '.join(miss + ([] if fast else ['rustscan/naabu/masscan']))}")
    if Confirm.ask("    Install every PieVa requirement now?", default=True):
        run_setup()
        _which_cache.clear()


# ------------------------------------------------------------------------------------------ session
class Session:
    def __init__(self, args, settings: Settings, outdir: str, prompt: dict, meta: dict):
        self.args = args
        self.settings = settings
        self.outdir = outdir
        self.prompt = prompt
        self.meta = meta
        self.targets = []
        self.services: List[Service] = []
        self.udp_scanned = False
        self.results: Dict[Tuple[str, str, int, str, str], Result] = {}
        self.ping_skipped = []
        self.interactive = sys.stdin.isatty() and not getattr(args, "modes", None)

    # -------------------------------------------------------------- discovery
    def discover(self) -> None:
        a = self.args
        disc_dir = os.path.join(self.outdir, "discovery")
        check_tcp = sorted({p for c in REGISTRY.values() if c.proto == "tcp" for p in c.ports})
        check_udp = sorted({p for c in REGISTRY.values() if c.proto == "udp" for p in c.ports})
        extra = sorted({p for t in self.targets for p in t.extra_ports})
        if a.ports:
            tcp = sorted(set(ports_arg(a.ports)) | set(extra))
        else:
            n = PROFILES[a.profile or "full"]
            tcp = list(range(1, 65536)) if n >= 65535 else sorted(set(top_ports(n)) | set(check_tcp) | set(extra) |
                                                                  set(self.settings.http_ports))
            if not tcp:
                tcp = sorted(set(check_tcp) | set(extra))
        udp = [] if a.no_udp else (ports_arg(a.udp_ports) or check_udp)

        if a.nmap_xml:
            svcs = parse_nmap_xml(a.nmap_xml)
            from .discovery import _attach_hostnames
            self.services = _attach_hostnames(svcs, self.targets)
            self.udp_scanned = any(s.proto == "udp" for s in svcs)
            console.print(f"[green]Loaded {len(self.services)} services from {a.nmap_xml}[/green]")
            return

        engine = a.engine if (a.engine == "connect" or which("nmap")) else "connect"
        # ---- host discovery (ping): split active / not active
        if not a.no_ping:
            from .discovery import ping_sweep, write_host_lists
            console.print(f"[cyan][*][/cyan] Host discovery (ICMP echo/timestamp + TCP ping) on {len({t.ip for t in self.targets})} host(s)")
            active, inactive, reasons = ping_sweep(self.targets, disc_dir, self.settings.is_root, None,
                                                   use_nmap=(engine == "nmap"))
            write_host_lists(self.outdir, self.targets, active, inactive, reasons)
            self.meta["hosts_active"], self.meta["hosts_inactive"] = len(active), len(inactive)
            console.print(f"    [green]active: {len(active)}[/green]  [dim]not active: {len(inactive)}[/dim]  "
                          f"-> live_hosts.txt / not_live_hosts.txt")
            if a.ping_only:
                self.targets = []
                return
            self.ping_skipped = [t for t in self.targets if t.ip not in set(active)]
            self.targets = [t for t in self.targets if t.ip in set(active)]
            if not self.targets:
                console.print("[yellow][!] No host answered ping (ICMP + TCP 22,80,135,139,443,445,3389,8080). "
                              "Firewalls often block these probes.[/yellow]")
                if self.interactive and Confirm.ask("    Port-scan all targets anyway (like nmap -Pn)?", default=True):
                    self.targets, self.ping_skipped = self.ping_skipped, []
                else:
                    console.print("    Re-run with [bold]--no-ping[/bold] to scan them anyway.")
                    return
        self.resolve_rates(len({t.ip for t in self.targets}), len(tcp))
        scanner = pick_scanner(a.scanner, self.settings.is_root) if engine == "nmap" else "connect"
        if a.scanner not in ("auto", "nmap") and scanner != a.scanner:
            console.print(f"[yellow][!][/yellow] {a.scanner} not usable here "
                          f"({'needs root' if a.scanner == 'masscan' and not self.settings.is_root else 'not installed'}) - using {scanner}")
        self.meta["scanner_tool"] = scanner
        console.print(f"[cyan][*][/cyan] Discovery: sweep=[bold]{scanner}[/bold] + nmap -sV confirm  tcp_ports={len(tcp)} "
                      f"udp_ports={len(udp) if (self.settings.is_root and engine == 'nmap') else 0} "
                      f"hosts={len({t.ip for t in self.targets})}")
        if udp and not self.settings.is_root and engine == "nmap":
            console.print("[yellow][!][/yellow] Not root: UDP discovery skipped, UDP checks will probe default ports "
                          "directly (run with sudo for full UDP).")

        def prog(line: str) -> None:
            if line.startswith("Phase "):
                console.print(f"[cyan][*][/cyan] {line}")
            elif "Discovered open port" in line:
                console.print(f"    [green]+[/green] {line.replace('Discovered open port ', '')}")
            elif "Stats:" in line or "% done" in line:
                console.print(f"    [dim]{line.strip()}[/dim]")
            elif "requires root" in line or "QUITTING" in line or line.startswith(("[!]", "WARNING", "Failed", "nmap:", "Unable")):
                console.print(f"    [red]{line.strip()}[/red]")
            elif line.startswith("[i]"):
                console.print(f"    [dim]{line.strip()}[/dim]")

        if self.settings.window:
            from .soc import wait_for_window
            wait_for_window(self.settings.window, lambda m: console.print(f"[yellow][!][/yellow] {m}"))
        if engine == "nmap":
            self.services, self.udp_scanned = nmap_discover(
                self.targets, tcp, udp, disc_dir, self.settings.is_root, a.timing, prog, min_rate=a.min_rate,
                max_rate=a.max_rate, scanner=scanner, soc=self.settings.soc, workers=min(16, max(4, len({t.ip for t in self.targets}) // 10)) if self.settings.soc
                else min(32, max(8, len({t.ip for t in self.targets}) // 4)))
            self._last_disc = (disc_dir, scanner)
        else:
            self.services, self.udp_scanned = connect_discover(
                self.targets, sorted(set(check_tcp) | set(extra) | set(tcp if a.ports else [])), progress=prog)
        if self.services:
            enrich_services(self.services, progress=lambda m: console.print(f"    [green]+[/green] {m}"))
        if self.settings.is_root is False and a.no_udp:
            self.udp_scanned = True  # suppress blind UDP probes when user disabled UDP
        if a.no_udp:
            self.udp_scanned = True

    def check_ports(self) -> List[int]:
        return sorted({p for c in REGISTRY.values() if c.proto == "tcp" for p in c.ports} | set(self.settings.http_ports))

    def resolve_rates(self, nhosts: int, nports: int = 65535) -> None:
        """--max-rate is a TOTAL rate. SOC mode budgets ~300 pkt/s per host (what each host sees stays low),
        so 40 hosts are not crawled at 300 pkt/s in total (40 x 65535 ports would take ~2.5 h)."""
        a = self.args
        if self.settings.soc and not a.user_max_rate:
            a.max_rate = min(10000, 300 * max(1, nhosts))
            a.min_rate = min(a.min_rate, a.max_rate)
        elif not self.settings.soc and not a.user_max_rate:
            a.min_rate = max(a.min_rate, 10000)
        rate = a.max_rate or a.min_rate
        est = (nports * nhosts) / max(rate, 1) / 60
        console.print(f"[cyan][*][/cyan] Sweep rate: {rate} pkt/s total for {nhosts} host(s) "
                      f"(~{rate // max(1, nhosts)}/s per host; {nports}-port sweep ≈ {max(est, 1):.0f} min worst case)")

    def explain_no_services(self) -> None:
        """Why the menu would show 0 targets everywhere."""
        disc = os.path.join(self.outdir, "discovery")
        console.print("\n[bold yellow][!] Discovery found 0 open ports - every check would show Targets 0.[/bold yellow]")
        console.print("    Checks only run against open services, so there is nothing to test yet. Likely reasons:")
        reasons = []
        skipped = getattr(self, "ping_skipped", [])
        if skipped:
            reasons.append(f"{len(skipped)} host(s) did not answer ping and were NOT port-scanned "
                           "(see not_live_hosts.txt) -> re-run with [bold]--no-ping[/bold]")
        reasons += ["a firewall between you and the targets drops the probes (try from another network segment / jump box)",
                    "the scan was stopped early or hit the scan --window",
                    "wrong targets / VPN not connected (try: nc -vz <ip> 443)"]
        for r in reasons:
            console.print(f"     • {r}")
        console.print(f"    Raw scanner output: [bold]{disc}[/bold]")

    def rescan_skipped(self) -> bool:
        skipped = getattr(self, "ping_skipped", [])
        if not skipped or not self.interactive:
            return False
        if not Confirm.ask(f"    Port-scan the {len(skipped)} host(s) that did not answer ping?", default=True):
            return False
        self.targets, self.ping_skipped = skipped, []
        self.args.no_ping = True
        self.discover()
        return bool(self.services)

    def show_services(self) -> None:
        t = Table(title=f"Open services ({len(self.services)})", box=box.SIMPLE)
        for c in ("Host", "Hostname", "Port", "Service", "Product / Version", "TLS"):
            t.add_column(c)
        seen = set()
        for s in sorted(self.services, key=lambda s: (s.host, s.proto, s.port)):
            k = (s.host, s.hostname, s.port, s.proto)
            if k in seen:
                continue
            seen.add(k)
            t.add_row(s.host, s.hostname, f"{s.port}/{s.proto}", s.name or "?", s.banner, "✓" if s.is_tls else "")
        console.print(t)

    # -------------------------------------------------------------- running
    def run_checks(self, names: List[str]) -> None:
        checks = [REGISTRY[n] for n in names if n in REGISTRY]
        jobs = plan(self.services, self.targets, checks, self.settings, self.udp_scanned)
        if not jobs:
            console.print(f"[yellow]Skipped: no open service matches {', '.join(names)} (Targets 0). "
                          "Pick checks with a green Targets count.[/yellow]")
            return
        nh = len({s.host for s in self.services}) or 1
        # SOC: about one probe per 8 hosts in parallel (each host still sees ~1 check at a time), 3..16
        workers = self.args.workers or (min(16, max(3, nh // 8)) if self.settings.soc
                                        else min(32, max(8, nh // 3, (os.cpu_count() or 2) * 2)))
        console.print(f"[cyan][*][/cyan] Running {len(jobs)} probes across {len(checks)} checks with {workers} workers "
                      "(Ctrl-C to stop and keep partial results)")
        vulns = 0
        with Progress(SpinnerColumn(), TextColumn("[bold]{task.description}"), BarColumn(), MofNCompleteColumn(),
                      TimeElapsedColumn(), console=console, transient=True) as prog:
            task = prog.add_task("scanning", total=len(jobs))

            def done(r: Result) -> None:
                nonlocal vulns
                prog.advance(task)
                key = (r.check, r.host, r.port, r.proto, r.hostname)
                self.results[key] = r
                if r.status in (Status.VULNERABLE, Status.MANUAL):
                    vulns += 1
                    for i in r.issues:
                        tag = "[bold yellow]MANUAL[/bold yellow]" if i.manual else "[bold red]VULN  [/bold red]"
                        prog.console.print(f"  {tag} {r.label:<26} {r.check:<10} [{i.severity}] {escape(i.title)}")
                elif r.status == Status.ERROR:
                    prog.console.print(f"  [magenta]ERR [/magenta] {r.label:<26} {r.check:<10} {r.error[:90]}")
            try:
                def bg_note(n: int) -> None:
                    prog.console.print(f"[cyan][*][/cyan] {n} long-running probe(s) (dirsearch etc.) started in the background "
                                       "- other checks continue in parallel")
                execute(jobs, self.settings, self.outdir, workers, self.prompt, render=not self.args.no_png, on_done=done,
                        on_background=bg_note)
            except PartialResults:
                console.print("\n[yellow][!] Interrupted - partial results saved.[/yellow]")
        self.meta["checks"] = sorted({r.check for r in self.results.values()})
        self.write_reports()
        self.summary(names)

    def summary(self, names: List[str]) -> None:
        t = Table(title="Results", box=box.SIMPLE)
        t.add_column("Check")
        for s in ("VULNERABLE", "MANUAL_VERIFICATION", "SAFE", "N/A", "ERROR"):
            t.add_column(s.replace("_VERIFICATION", ""), justify="right", style=STATUS_STYLE[s])
        for n in names:
            rs = [r for r in self.results.values() if r.check == n]
            if not rs:
                continue
            t.add_row(n, *[str(sum(1 for r in rs if r.status.value == s)) for s in
                           ("VULNERABLE", "MANUAL_VERIFICATION", "SAFE", "N/A", "ERROR")])
        console.print(t)
        tc = test_case_rows(list(self.results.values()))
        nv = sum(1 for x in tc if x["status"] == "Not Vulnerable")
        console.print(f"[cyan][*][/cyan] Test cases: [red]{sum(1 for x in tc if x['status'] == 'Vulnerable')} vulnerable[/red], "
                      f"[yellow]{sum(1 for x in tc if x['status'] == 'Manual Verification')} manual[/yellow], "
                      f"[green]{nv} not vulnerable[/green]" + (" (PoCs in not_vulnerable/)" if nv and not self.args.no_safe_png else ""))
        console.print(f"[green][+][/green] Report: [bold]{os.path.join(self.outdir, 'PieVa_VA_Report.xlsx')}[/bold]")

    def write_reports(self) -> None:
        res = list(self.results.values())
        self.meta["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        write_json(res, self.services, self.meta, os.path.join(self.outdir, "results.json"))
        write_csv(res, os.path.join(self.outdir, "summary.csv"), self.outdir)
        write_test_cases_csv(res, os.path.join(self.outdir, "test_cases.csv"), self.outdir)
        write_xlsx(res, self.services, self.meta, os.path.join(self.outdir, "PieVa_VA_Report.xlsx"), self.outdir)

    # -------------------------------------------------------------- menu
    def menu(self) -> None:
        while True:
            counts = eligible_counts(self.services, self.targets, self.settings, self.udp_scanned)
            names = sorted(REGISTRY, key=lambda n: (REGISTRY[n].heavy, REGISTRY[n].category != "web", n))
            t = Table(title="Select checks", box=box.ROUNDED, title_style="bold blue")
            for c, j in (("#", "right"), ("Check", "left"), ("Description", "left"), ("Targets", "right"), ("Done", "left")):
                t.add_column(c, justify=j)
            for i, n in enumerate(names, 1):
                chk = REGISTRY[n]
                cnt = counts.get(n, 0)
                miss = missing_tools(chk)
                done = sum(1 for k in self.results if k[0] == n)
                desc = escape(chk.title) + (f"  [red](missing: {', '.join(miss)})[/red]" if miss else "")
                t.add_row(str(i), f"[bold]{n}[/bold]" if cnt else f"[dim]{n}[/dim]", desc,
                          f"[green]{cnt}[/green]" if cnt else "[dim]0[/dim]", f"[cyan]{done}[/cyan]" if done else "")
            console.print(t)
            console.print("[bold]Enter[/bold] numbers/names (e.g. 1,3,smb) | [bold]a[/bold]=all standard | "
                          "[bold]A[/bold]=all incl. heavy | [bold]s[/bold]=services | [bold]r[/bold]=report | "
                          "[bold]q[/bold]=quit")
            try:
                choice = Prompt.ask("[blue]pieva[/blue]").strip()
            except (KeyboardInterrupt, EOFError):
                console.print()
                break
            if choice in ("q", "quit", "exit"):
                break
            if choice == "s":
                self.show_services()
                continue
            if choice == "r":
                self.write_reports()
                console.print(f"[green][+][/green] Report written to {self.outdir}")
                continue
            if choice == "a":
                sel = [n for n in names if not REGISTRY[n].heavy and counts.get(n, 0)]
            elif choice == "A":
                sel = [n for n in names if counts.get(n, 0)]
            else:
                sel = []
                for tok in choice.replace(" ", ",").split(","):
                    if tok.isdigit() and 1 <= int(tok) <= len(names):
                        sel.append(names[int(tok) - 1])
                    elif tok in REGISTRY:
                        sel.append(tok)
            if not sel:
                if choice in ("a", "A"):
                    console.print("[yellow]No check has a target (all show 0): no open service matches them. "
                                  "Press s to see the services found.[/yellow]")
                else:
                    console.print("[yellow]Not understood - enter numbers (1,3), names (smb,tls), a, A, s, r or q.[/yellow]")
                continue
            try:
                self.run_checks(sel)
            except KeyboardInterrupt:
                console.print("[yellow]Interrupted.[/yellow]")
                self.write_reports()


def rebuild(run_dir: str, args) -> int:
    path = os.path.join(run_dir, "results.json")
    if not os.path.exists(path):
        console.print(f"[red]No results.json in {run_dir}[/red]")
        return 1
    results, services, meta = load_json(path)
    style = args.style or meta.get("style") or ("powershell" if meta.get("platform") == "windows-powershell" else "kali")
    prompt = prompt_identity(args, style, meta)
    for r in results:
        if r.steps and r.status != Status.NA:
            from .engine import safe_name
            base = os.path.join(run_dir, "checks", r.check, safe_name(r.label.replace(":", "_")))
            r.evidence_txt = write_txt(r, base + ".txt", **prompt)
            if not args.no_png and r.status != Status.ERROR:
                r.evidence_png = render_png(r, base + ".png", **prompt)
                from .engine import render_issue_pngs, render_safe_pngs
                render_issue_pngs(r, run_dir, prompt)
                if not args.no_safe_png:
                    render_safe_pngs(r, run_dir, prompt)
    write_json(results, services, meta, path)
    write_csv(results, os.path.join(run_dir, "summary.csv"), run_dir)
    write_test_cases_csv(results, os.path.join(run_dir, "test_cases.csv"), run_dir)
    write_xlsx(results, services, meta, os.path.join(run_dir, "PieVa_VA_Report.xlsx"), run_dir)
    console.print(f"[green][+][/green] Rebuilt evidence and report in {run_dir}")
    return 0


def prompt_identity(args, style: str = "kali", meta: Optional[dict] = None) -> dict:
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    if args.prompt and "@" in args.prompt:
        user, host = args.prompt.split("@", 1)
        root = user == "root"
    elif meta and meta.get("platform") == "windows-powershell" and "@" in meta.get("scanner", ""):
        user, host = meta["scanner"].split("@", 1)
        root = False
    else:
        user = "root" if root else getpass.getuser()
        host = socket.gethostname().split(".")[0] or "kali"
    clock = "" if getattr(args, "no_clock", False) else getattr(args, "clock_format", "%H:%M")
    return {"user": user, "host": host, "root": root, "clock": clock, "style": style}


def ask_profile() -> str:
    n = len({p for c in REGISTRY.values() if c.proto == "tcp" for p in c.ports})
    console.print("\n[bold]Port coverage[/bold]")
    console.print("  [cyan]1[/cyan]) Full scan    - all 65535 TCP ports (complete, slower on big scopes)")
    console.print(f"  [cyan]2[/cyan]) Check ports  - only the {n} ports PieVa's checks test (fastest: SMB, RDP, SSH, TLS, web, DBs ...)")
    console.print("  [cyan]3[/cyan]) Top 1000     - nmap top 1000 + check ports")
    try:
        ans = Prompt.ask("[blue]coverage[/blue]", choices=["1", "2", "3"], default="1")
    except (KeyboardInterrupt, EOFError):
        ans = "1"
    return {"1": "full", "2": "checks", "3": "standard"}[ans]


def ask_mode() -> str:
    console.print("\n[bold]Select scanning engine[/bold]")
    console.print("  [cyan]1[/cyan]) Kali       - Kali tools (nmap, sslscan, ssh-audit, smbclient ...), Kali terminal evidence")
    console.print("  [cyan]2[/cyan]) PowerShell - built-in PowerShell/.NET engine (no tools needed), PowerShell terminal evidence")
    try:
        ans = Prompt.ask("[blue]engine[/blue]", choices=["1", "2", "kali", "powershell"], default="1")
    except (KeyboardInterrupt, EOFError):
        return "kali"
    return "powershell" if ans in ("2", "powershell") else "kali"


def strftime_to_dotnet(fmt: str) -> str:
    for a, b in (("%H", "HH"), ("%M", "mm"), ("%S", "ss"), ("%d", "dd"), ("%m", "MM"), ("%Y", "yyyy"), ("%y", "yy"),
                 ("%b", "MMM"), ("%a", "ddd"), ("%I", "hh"), ("%p", "tt")):
        fmt = fmt.replace(a, b)
    return fmt


def run_powershell_engine(args) -> int:
    """Hand the scan to pieva.ps1 (PowerShell engine) with the same options."""
    import shutil
    import subprocess
    ps1 = os.path.join(os.path.dirname(__file__), "data", "pieva.ps1")
    shell = shutil.which("pwsh") or shutil.which("powershell") or shutil.which("powershell.exe")
    if not shell or not os.path.exists(ps1):
        console.print("[red]PowerShell engine needs PowerShell 7 (pwsh). On Kali: sudo apt install -y powershell[/red]")
        return 2
    argv = [shell, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1, "-Mode", "powershell"]
    if args.target:
        argv += ["-Target", ",".join(args.target)]
    if args.targets:
        argv += ["-TargetFile", os.path.abspath(args.targets)]
    if args.ports:
        argv += ["-Ports", args.ports]
    elif args.profile != "full":
        argv += ["-Ports", ",".join(str(p) for p in top_ports(PROFILES[args.profile]))]
    if args.modes and args.modes not in ("all", "all+heavy"):
        argv += ["-Checks", args.modes]
    if args.fast:
        argv += ["-Fast"]
    for flag, val in (("-Engagement", args.engagement), ("-Project", args.project), ("-Window", args.window),
                      ("-Prompt", args.prompt), ("-Style", args.style)):
        if val:
            argv += [flag, val]
    argv += ["-OutDir", os.path.abspath(args.output), "-ClockFormat", strftime_to_dotnet(args.clock_format)]
    if args.no_png:
        argv += ["-NoPng"]
    if args.no_safe_png:
        argv += ["-NoSafePng"]
    if args.no_udp:
        argv += ["-NoUdp"]
    console.print(f"[cyan][*][/cyan] PowerShell engine: {os.path.basename(shell)} {os.path.basename(ps1)}")
    return subprocess.call(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_safe_png:
        from . import engine
        engine.SAFE_PNG["enabled"] = False
    if args.list_checks:
        list_checks()
        return 0
    if args.check_deps:
        return check_deps()
    if args.setup:
        return run_setup()
    if args.rebuild:
        return rebuild(args.rebuild, args)
    if args.mode == "ask":
        args.mode = ask_mode() if sys.stdin.isatty() else "kali"
    if args.mode == "powershell":
        return run_powershell_engine(args)

    console.print(BANNER.format(ver=__version__, n=len(REGISTRY)))
    offer_setup()
    raw = list(args.target)
    if args.targets:
        raw += load_target_file(args.targets)
    if not raw:
        try:
            raw = [Prompt.ask("[blue]Targets[/blue] (IP / CIDR / host / file path)")]
        except (KeyboardInterrupt, EOFError):
            return 1
        if raw and os.path.isfile(raw[0]):
            raw = load_target_file(raw[0])
    targets, warns = parse_targets(raw)
    for w in warns:
        console.print(f"[yellow][!][/yellow] {w}")
    if not targets:
        console.print("[red]No valid targets.[/red]")
        return 1

    run_id = datetime.now().strftime("run_%Y%m%d_%H%M%S")
    outdir = os.path.abspath(args.output if args.no_run_id else os.path.join(args.output, run_id))
    os.makedirs(outdir, exist_ok=True)
    settings = Settings(timeout=args.timeout, dirsearch_time=args.dirsearch_time, domain=args.domain, wordlist=args.wordlist,
                        snmp_communities=args.snmp_communities, http_ports=ports_arg(args.http_ports),
                        dirsearch_ports=ports_arg(args.dirsearch_ports), cors_ports=ports_arg(args.cors_ports),
                        outdir=outdir)
    # ---- SOC-friendly setup -------------------------------------------------
    from . import soc as socmod
    from . import discovery as discmod
    from . import engine as engmod
    args.soc_friendly = not args.fast
    args.user_max_rate = bool(args.max_rate)
    if args.soc_friendly:
        settings.soc = True
        if args.timing == "4":
            args.timing = "3"
        args.min_rate = min(args.min_rate, args.max_rate or 300)
        settings.probe_delay = args.probe_delay or 1.0
    else:
        settings.probe_delay = args.probe_delay
    ua = args.user_agent or (f"PieVa-VAPT/{args.engagement}" if args.engagement else
                             (f"PieVa-VAPT/{__version__}" if args.soc_friendly else ""))
    settings.user_agent = ua
    if ua:
        settings.curl_home = socmod.write_curlrc(outdir, ua)
    try:
        settings.window = socmod.parse_window(args.window)
    except (ValueError, IndexError):
        console.print(f"[red]Invalid --window '{args.window}' (use HH:MM-HH:MM)[/red]")
        return 2
    settings.source_ips = {t.ip: socmod.source_ip_for(t.ip) for t in targets}
    log = socmod.ActivityLog(os.path.join(outdir, "scan_activity_log.csv"))
    settings.activity_log = log
    discmod.CMD_HOOK["fn"] = lambda cmd, a_, b_, rc: log.write(a_, b_, ", ".join(sorted(set(settings.source_ips.values()))),
                                                               "discovery", 0, "tcp/udp", "discovery", cmd, rc)
    engmod.WINDOW_NOTIFY["fn"] = lambda m: console.print(f"[yellow][!][/yellow] {m}")

    prompt = prompt_identity(args, args.style or "kali")
    meta = {"project": args.project, "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "version": __version__,
            "scanner": f"{prompt['user']}@{prompt['host']}", "targets": ", ".join(raw)[:500],
            "title": f"PieVa - Network Vulnerability Assessment Report{(' - ' + args.project) if args.project else ''}",
            "platform": "kali", "style": args.style or "kali"}
    with open(os.path.join(outdir, "targets.txt"), "w") as fh:
        fh.write("\n".join(raw) + "\n")
    srcs = sorted(set(settings.source_ips.values()))
    meta.update({"engagement": args.engagement, "source_ips": ", ".join(srcs), "user_agent": ua,
                 "window": args.window, "mode": "SOC-friendly (low impact)" if args.soc_friendly else "standard"})
    if args.soc_friendly or args.engagement:
        desc = (f"SOC-friendly: nmap -T{args.timing}, ~{args.max_rate or 300} pkt/s per host, 3 parallel checks, "
                f"{settings.probe_delay:g}s between checks") if args.soc_friendly else "standard"
        npath = os.path.join(outdir, "SOC_notification.txt")
        socmod.write_notice(npath, args.engagement, args.project, srcs, ua or "curl default", raw, args.window, desc,
                            meta["scanner"])
        console.print(f"[green][+][/green] SOC notice: [bold]{npath}[/bold]  (share with the client SOC before scanning)")
        console.print(f"    source IP(s): {', '.join(srcs)} • User-Agent: {ua} • window: {args.window or 'any'}")
    console.print(f"[cyan][*][/cyan] {len(targets)} target(s) • output → [bold]{outdir}[/bold]")

    if not args.ports and not args.profile:
        args.profile = ask_profile() if (sys.stdin.isatty() and not args.modes) else "full"
    meta["coverage"] = f"ports {args.ports}" if args.ports else args.profile
    s = Session(args, settings, outdir, prompt, meta)
    s.targets = targets
    try:
        s.discover()
    except KeyboardInterrupt:
        console.print("[yellow]Discovery interrupted.[/yellow]")
        return 1
    if args.ping_only or not s.targets:
        console.print(f"[green][+][/green] Host lists in [bold]{outdir}[/bold] (live_hosts.txt, not_live_hosts.txt, host_status.csv)")
        return 0
    if not s.services:
        s.explain_no_services()
        if not s.rescan_skipped():
            s.write_reports()
            console.print(f"[green][+][/green] Host lists and raw scan output in [bold]{outdir}[/bold]")
            return 1
    s.show_services()

    if args.modes:
        m = args.modes.strip().lower()
        if m in ("all", "all+heavy"):
            names = [n for n, c in REGISTRY.items() if (not c.heavy or args.heavy or m == "all+heavy")]
        else:
            names = [x.strip() for x in m.split(",") if x.strip()]
            bad = [x for x in names if x not in REGISTRY]
            if bad:
                console.print(f"[red]Unknown check(s): {', '.join(bad)}. Use --list-checks.[/red]")
                return 2
        s.run_checks(names)
    else:
        s.menu()
        if s.results:
            s.write_reports()
    console.print(f"[green][+][/green] Done. Results in [bold]{outdir}[/bold]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
