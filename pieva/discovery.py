"""Port and service discovery (nmap engine with a pure-Python fallback)."""
from __future__ import annotations

import os
import re
import socket
import ssl
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .models import Service
from .runner import which
from .targets import Target

NMAP_SERVICES = ["/usr/share/nmap/nmap-services", "/usr/local/share/nmap/nmap-services",
                 "/opt/homebrew/share/nmap/nmap-services"]


def top_ports(n: int, proto: str = "tcp") -> List[int]:
    """Top-N ports by frequency, read from nmap-services."""
    for path in NMAP_SERVICES:
        if os.path.exists(path):
            rows = []
            with open(path, errors="ignore") as fh:
                for ln in fh:
                    if ln.startswith("#"):
                        continue
                    parts = ln.split()
                    if len(parts) >= 3 and parts[1].endswith("/" + proto):
                        try:
                            rows.append((float(parts[2]), int(parts[1].split("/")[0])))
                        except ValueError:
                            pass
            rows.sort(reverse=True)
            return [p for _, p in rows[:n]]
    return []


def parse_port_spec(spec: str) -> List[int]:
    if spec.strip() in ("-", "all", "1-65535"):
        return list(range(1, 65536))
    ports: Set[int] = set()
    for part in spec.split(","):
        part = part.strip().replace("T:", "")
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a or 1), int(b or 65535) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def compress_ports(ports: Iterable[int]) -> str:
    ps = sorted(set(ports))
    out, i = [], 0
    while i < len(ps):
        j = i
        while j + 1 < len(ps) and ps[j + 1] == ps[j] + 1:
            j += 1
        out.append(str(ps[i]) if i == j else f"{ps[i]}-{ps[j]}")
        i = j + 1
    return ",".join(out)


def parse_nmap_xml(path: str, proto_filter: Optional[str] = None) -> List[Service]:
    services: List[Service] = []
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, FileNotFoundError):
        return services
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address")
        if addr is None:
            continue
        ip = addr.get("addr")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            proto = port.get("protocol")
            if proto_filter and proto != proto_filter:
                continue
            svc = port.find("service")
            services.append(Service(
                host=ip, port=int(port.get("portid")), proto=proto,
                name=(svc.get("name") if svc is not None else "") or "",
                product=(svc.get("product") if svc is not None else "") or "",
                version=(svc.get("version") if svc is not None else "") or "",
                tunnel=(svc.get("tunnel") if svc is not None else "") or "",
            ))
    return services


CMD_HOOK: dict = {}  # {"fn": callable(cmd, started, finished, rc)} - activity log for discovery commands


def _run_nmap(args: List[str], progress: Optional[Callable[[str], None]]) -> int:
    from datetime import datetime as _dt
    started = _dt.now().astimezone().isoformat(timespec="seconds")
    rc = _run_nmap_inner(args, progress)
    if CMD_HOOK.get("fn"):
        CMD_HOOK["fn"](" ".join(args), started, _dt.now().astimezone().isoformat(timespec="seconds"), rc)
    return rc


def _run_nmap_inner(args: List[str], progress: Optional[Callable[[str], None]]) -> int:
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    for line in proc.stdout:  # type: ignore[union-attr]
        line = line.rstrip()
        if progress and line and ("Stats:" in line or "% done" in line or "Nmap scan report" in line
                                  or "QUITTING" in line or "requires root" in line or "Discovered open port" in line
                                  or line.startswith(("WARNING", "Failed to", "nmap:", "Unable to", "You requested"))):
            progress(line)
    return proc.wait()


SCANNERS = ("auto", "nmap", "rustscan", "naabu", "masscan")
TARPIT_PORTS = 1000      # a host "open" on more ports than this is a firewall/SYN-proxy answering everything


def pick_scanner(requested: str, is_root: bool) -> str:
    """auto -> fastest installed scanner (rustscan > naabu > masscan[root]) else nmap."""
    if requested != "auto":
        if requested == "masscan" and not is_root:
            return "nmap"
        return requested if which(requested) or requested == "nmap" else "nmap"
    for cand in ("rustscan", "naabu"):
        if which(cand):
            return cand
    if is_root and which("masscan"):
        return "masscan"
    return "nmap"


def _log_cmd(args: List[str], started: str, rc: int) -> None:
    if CMD_HOOK.get("fn"):
        from datetime import datetime as _dt
        CMD_HOOK["fn"](" ".join(args), started, _dt.now().astimezone().isoformat(timespec="seconds"), rc)


def _run_capture(args: List[str], outfile: str, progress: Optional[Callable[[str], None]], timeout: int = 6 * 3600) -> str:
    """Run a fast scanner, save its raw output as evidence, return stdout."""
    from datetime import datetime as _dt
    started = _dt.now().astimezone().isoformat(timespec="seconds")
    try:
        proc = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
        out, rc = proc.stdout + ("\n" + proc.stderr if proc.stderr else ""), proc.returncode
    except (OSError, subprocess.TimeoutExpired) as e:
        out, rc = f"[!] {e}", -1
    with open(outfile, "w") as fh:
        fh.write("$ " + " ".join(args) + "\n" + out)
    _log_cmd(args, started, rc)
    if rc != 0 and progress:
        progress(f"[!] {args[0]} exited with code {rc} - see {outfile}")
    return out


def fast_sweep(scanner: str, ips: List[str], tcp_ports: List[int], outdir: str, rate: int, soc: bool,
               progress: Optional[Callable[[str], None]]) -> Optional[List[Tuple[str, int]]]:
    """Phase 1 with a fast scanner. Returns [(ip, port)] or None if the scanner failed (caller falls back to nmap)."""
    tfile = os.path.join(outdir, "targets_ips.txt")
    full = len(tcp_ports) >= 65535
    pspec = "1-65535" if full else compress_ports(tcp_ports)
    found: List[Tuple[str, int]] = []
    if scanner == "rustscan":
        batch = str(min(max(rate, 200), 4500 if soc else 15000))   # concurrent sockets = effective rate control
        args = ["rustscan", "-a", tfile, "-b", batch, "-t", "1000" if soc else "800", "--ulimit", "8000" if soc else "20000",
                "--tries", "2", "-g", "--scan-order", "random" if soc else "serial"]
        args += ["-r", pspec] if full else ["-p", ",".join(str(p) for p in sorted(set(tcp_ports)))]
        out = _run_capture(args, os.path.join(outdir, "rustscan.txt"), progress)
        for m in re.finditer(r"^(\S+)\s+->\s+\[([\d,\s]*)\]", out, re.M):
            found += [(m.group(1), int(p)) for p in m.group(2).replace(" ", "").split(",") if p.isdigit()]
        if not found and re.search(r"(error|panic|Usage:|unexpected argument)", out, re.I):
            return None
    elif scanner == "naabu":
        syn = hasattr(os, "geteuid") and os.geteuid() == 0 and not any(i.startswith("127.") for i in ips)
        args = ["naabu", "-list", tfile, "-p", "-" if full else pspec, "-rate", str(rate), "-retries", "2",
                "-silent", "-no-color", "-duc", "-scan-type", "s" if syn else "c", "-c", "50" if soc else "200"]
        out = _run_capture(args, os.path.join(outdir, "naabu.txt"), progress)
        found = [(m.group(1), int(m.group(2))) for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+):(\d+)\s*$", out, re.M)]
        if not found and re.search(r"(FTL|fatal|could not)", out, re.I):
            return None
    elif scanner == "masscan":
        lst = os.path.join(outdir, "masscan.lst")
        if any(i.startswith("127.") for i in ips):
            return None                      # masscan cannot scan the local loopback stack
        args = ["masscan", "-iL", tfile, "-p", pspec, "--rate", str(rate), "--retries", "1", "--wait", "5", "-oL", lst]
        out = _run_capture(args, os.path.join(outdir, "masscan.txt"), progress)
        try:
            with open(lst) as fh:
                found = [(m.group(2), int(m.group(1))) for m in re.finditer(r"^open\s+tcp\s+(\d+)\s+(\S+)", fh.read(), re.M)]
        except FileNotFoundError:
            return None
    else:
        return None
    return sorted(set(found))


def nmap_discover(targets: List[Target], tcp_ports: List[int], udp_ports: List[int], outdir: str,
                  is_root: bool, timing: str = "4", progress: Optional[Callable[[str], None]] = None,
                  version_detect: bool = True, min_rate: int = 1500, max_rate: int = 0,
                  scanner: str = "nmap", soc: bool = True, workers: int = 4) -> Tuple[List[Service], bool]:
    """Phase 1: port sweep (nmap or a fast scanner). Phase 2: nmap -sV per host, only on the open ports.
    With a fast scanner, a port is kept only if nmap confirms it open (no false positives)."""
    os.makedirs(outdir, exist_ok=True)
    ips = sorted({t.ip for t in targets})
    tfile = os.path.join(outdir, "targets_ips.txt")
    with open(tfile, "w") as fh:
        fh.write("\n".join(ips) + "\n")
    services: List[Service] = []
    scan = "-sS" if is_root else "-sT"
    rate = ["--max-rate", str(max_rate)] if max_rate else []
    if max_rate and min_rate > max_rate:
        min_rate = max_rate
    hostgroup = ["--min-hostgroup", str(min(64, max(1, len(ips))))]

    # ---------------- Phase 1
    pairs: Optional[List[Tuple[str, int]]] = None
    if scanner != "nmap":
        if progress:
            progress(f"Phase 1: {scanner} sweep of {len(tcp_ports)} TCP ports on {len(ips)} host(s) (rate {max_rate or min_rate}/s)")
        pairs = fast_sweep(scanner, ips, tcp_ports, outdir, max_rate or min_rate, soc, progress)
        if pairs is None and progress:
            progress(f"[!] {scanner} failed - falling back to nmap for the sweep")
    sweep_ports = tcp_ports
    if pairs == [] and scanner != "nmap":
        # a fast scanner that finds nothing is double-checked by nmap, so a silent scanner failure is not a clean result
        sweep_ports = sorted(set(top_ports(1000)) & set(tcp_ports)) or tcp_ports
        if progress:
            progress(f"[!] {scanner} found no open ports - double-checking with nmap on the top {len(sweep_ports)} ports")
        pairs = None
    if pairs is None:
        scanner = "nmap"
        sweep_xml = os.path.join(outdir, "nmap_tcp_allports.xml")
        if progress:
            progress(f"Phase 1: nmap sweep of {len(sweep_ports)} TCP ports on {len(ips)} host(s)")
        _run_nmap(["nmap", "-v", "-Pn", "-n", scan, "--open", f"-T{timing}", "--min-rate", str(min_rate), "--max-retries", "2",
                   *hostgroup, "--stats-every", "30s", *rate, "-p", compress_ports(sweep_ports), "-oX", sweep_xml,
                   "-oN", os.path.join(outdir, "nmap_tcp_allports.txt"), "-iL", tfile], progress)
        pairs = [(s.host, s.port) for s in parse_nmap_xml(sweep_xml, "tcp")]

    # tarpit / SYN-proxy guard: hosts "open" on everything are firewalls, not real services
    per_host: Dict[str, List[int]] = {}
    for ip, port in pairs:
        per_host.setdefault(ip, []).append(port)
    for ip, plist in list(per_host.items()):
        if len(plist) > TARPIT_PORTS:
            if progress:
                progress(f"[!] {ip} answered on {len(plist)} ports (firewall/SYN proxy) - verifying only common ports")
            per_host[ip] = [p for p in plist if p in set(top_ports(1000)) or p in (80, 443, 8080, 8443)]
    with open(os.path.join(outdir, "phase1_open_ports.txt"), "w") as fh:
        for ip in sorted(per_host, key=lambda x: tuple(int(o) if o.isdigit() else 0 for o in x.split("."))):
            fh.write(f"{ip}: {','.join(map(str, sorted(per_host[ip])))}\n")

    # ---------------- Phase 2: per-host nmap -sV, several hosts in parallel
    if per_host:
        if progress:
            progress(f"Phase 2: nmap service detection on {sum(len(v) for v in per_host.values())} open port(s) "
                     f"across {len(per_host)} host(s), {min(workers, len(per_host))} in parallel")
        p2dir = os.path.join(outdir, "phase2")
        os.makedirs(p2dir, exist_ok=True)

        def detect(item):
            ip, plist = item
            xml = os.path.join(p2dir, f"{ip}.xml")
            args = ["nmap", "-Pn", "-n", scan, "--open", f"-T{timing}", "--max-retries", "2", *rate,
                    "-p", compress_ports(plist), "-oX", xml, "-oN", os.path.join(p2dir, f"{ip}.txt"), ip]
            if version_detect:
                args[4:4] = ["-sV", "--version-light"]
            _run_nmap(args, None)
            return parse_nmap_xml(xml, "tcp")

        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(per_host)))) as ex:
            for svcs in ex.map(detect, per_host.items()):
                services += svcs
        confirmed = {(s.host, s.port) for s in services}
        dropped = [(ip, p) for ip, pl in per_host.items() for p in pl if (ip, p) not in confirmed]
        if dropped:
            with open(os.path.join(outdir, "phase1_unconfirmed_ports.txt"), "w") as fh:
                fh.write("# reported open by the fast sweep but NOT confirmed open by nmap - excluded (no false positives)\n")
                fh.write("\n".join(f"{ip}:{p}" for ip, p in dropped) + "\n")
            if progress:
                progress(f"[i] {len(dropped)} port(s) reported by {scanner} were not confirmed by nmap and were excluded "
                         f"(phase1_unconfirmed_ports.txt)")
        # merge into one nmap_tcp.xml-equivalent text for reference
        with open(os.path.join(outdir, "nmap_tcp.txt"), "w") as out:
            for f in sorted(os.listdir(p2dir)):
                if f.endswith(".txt"):
                    with open(os.path.join(p2dir, f)) as fh:
                        out.write(fh.read() + "\n")

    udp_scanned = False
    if udp_ports and is_root:
        udp_xml = os.path.join(outdir, "nmap_udp.xml")
        uargs = ["nmap", "-Pn", "-n", "-sU", "-sV", "--version-intensity", "0", "--open", f"-T{timing}",
                 "--max-retries", "1", *hostgroup, "--stats-every", "20s", *rate, "-p", compress_ports(udp_ports),
                 "-oX", udp_xml, "-oN", os.path.join(outdir, "nmap_udp.txt"), "-iL", tfile]
        _run_nmap(uargs, progress)
        services += [s for s in parse_nmap_xml(udp_xml, "udp")]
        udp_scanned = True
    return _attach_hostnames(services, targets), udp_scanned


def _attach_hostnames(services: List[Service], targets: List[Target]) -> List[Service]:
    by_ip: Dict[str, List[Target]] = {}
    for t in targets:
        by_ip.setdefault(t.ip, []).append(t)
    out: List[Service] = []
    for s in services:
        for t in by_ip.get(s.host, [Target(s.host)]):
            out.append(Service(**{**s.__dict__, "hostname": t.hostname}))
    return out


def _tcp_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _is_tls(host: str, ip: str, port: int, timeout: float = 4.0) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError):
        pass
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host if host and not host[0].isdigit() else None):
                return True
    except (OSError, ssl.SSLError):
        return False


NON_HTTP = {"ssh", "smtp", "submission", "ftp", "telnet", "pop3", "imap", "mysql", "ms-sql-s", "microsoft-ds",
            "netbios-ssn", "msrpc", "ldap", "globalcatLDAP", "kerberos-sec", "kpasswd5", "domain", "ms-wbt-server",
            "redis", "mongodb", "mongod", "postgresql", "vnc", "X11", "rpcbind", "nfs", "nfs_acl", "mountd",
            "memcache", "oracle-tns", "rsync", "exec", "login", "shell", "sip", "ncacn_http", "mysqlx", "amqp",
            "mqtt", "smux", "snmp", "ntp", "tftp", "asf-rmcp", "rtsp", "ajp13", "irc", "xmpp-client", "ldapssl"}


def _http_probe(host: str, ip: str, port: int, tls: bool, timeout: float = 4.0) -> bool:
    """True if the port answers an HTTP request (works for unknown/non-standard ports)."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return False
    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            sock = ctx.wrap_socket(sock, server_hostname=host if host and not host[0].isdigit() else None)
        sock.settimeout(timeout)
        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host or ip}\r\nUser-Agent: PieVa-VAPT\r\n\r\n".encode())
        data = sock.recv(16)
        return data.startswith(b"HTTP/")
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def enrich_services(services: List[Service], workers: int = 20,
                    progress: Optional[Callable[[str], None]] = None) -> List[Service]:
    """Probe every open TCP port that is not a known non-HTTP protocol for TLS and HTTP, so web/TLS checks
    (Host header, CORS, TRACE, certificate, deprecated TLS, version disclosure) also run on non-standard ports."""
    cand = [s for s in services if s.proto == "tcp" and s.name not in NON_HTTP and
            not (s.name.startswith("http") and s.tunnel)]

    def probe(s: Service):
        tls = s.tunnel == "ssl" or _is_tls(s.hostname, s.host, s.port)
        http = _http_probe(s.hostname, s.host, s.port, tls)
        return s, tls, http

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for s, tls, http in ex.map(probe, cand):
            changed = []
            if tls and s.tunnel != "ssl":
                s.tunnel = "ssl"
                changed.append("TLS")
            if http and not s.name.startswith("http"):
                s.name = "http"
                changed.append("HTTP")
            if changed and progress:
                progress(f"Identified {'/'.join(changed)} on {s.host}:{s.port}")
    return services


PING_TCP_PORTS = (22, 80, 135, 139, 443, 445, 3389, 8080)


def _ping_one(ip: str) -> Tuple[bool, str]:
    """ICMP echo (system ping), then TCP SYN/connect to common ports as fallback."""
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            ttl = ""
            for tok in r.stdout.split():
                if tok.lower().startswith("ttl="):
                    ttl = tok.split("=", 1)[1]
            return True, f"ICMP echo reply{(' ttl=' + ttl) if ttl else ''}"
    except (OSError, subprocess.TimeoutExpired):
        pass
    for p in PING_TCP_PORTS:
        if _tcp_open(ip, p, 1.0):
            return True, f"TCP {p} open"
    return False, "no ICMP reply, no response on TCP " + ",".join(map(str, PING_TCP_PORTS))


def ping_sweep(targets: List[Target], outdir: str, is_root: bool, progress: Optional[Callable[[str], None]] = None,
               use_nmap: bool = True) -> Tuple[List[str], List[str], dict]:
    """Host discovery. Returns (active_ips, inactive_ips, reasons). Writes the nmap evidence when nmap is used."""
    ips = sorted({t.ip for t in targets})
    reasons: dict = {}
    active: set = set()
    if use_nmap and which("nmap"):
        os.makedirs(outdir, exist_ok=True)
        tfile = os.path.join(outdir, "ping_targets.txt")
        with open(tfile, "w") as fh:
            fh.write("\n".join(ips) + "\n")
        xml = os.path.join(outdir, "nmap_ping.xml")
        args = ["nmap", "-sn", "-n", "-PE", "-PP", "-PS" + ",".join(map(str, PING_TCP_PORTS)), "-PA80,443",
                "--max-retries", "2", "-oX", xml, "-oN", os.path.join(outdir, "nmap_ping.txt"), "-iL", tfile]
        if not is_root:
            args = ["nmap", "-sn", "-n", "-PS" + ",".join(map(str, PING_TCP_PORTS)), "--max-retries", "2",
                    "-oX", xml, "-oN", os.path.join(outdir, "nmap_ping.txt"), "-iL", tfile]
        _run_nmap(args, progress)
        try:
            root = ET.parse(xml).getroot()
            for h in root.findall("host"):
                st = h.find("status")
                a = h.find("address")
                if st is not None and a is not None and st.get("state") == "up":
                    active.add(a.get("addr"))
                    reasons[a.get("addr")] = st.get("reason", "up")
        except (ET.ParseError, FileNotFoundError):
            pass
    else:
        with ThreadPoolExecutor(max_workers=64) as ex:
            for ip, (up, why) in zip(ips, ex.map(_ping_one, ips)):
                reasons[ip] = why
                if up:
                    active.add(ip)
    inactive = [ip for ip in ips if ip not in active]
    for ip in inactive:
        reasons.setdefault(ip, "no response to ICMP / TCP ping probes")
    return sorted(active, key=_ipkey), sorted(inactive, key=_ipkey), reasons


def _ipkey(ip: str):
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999, ip)


def write_host_lists(outdir: str, targets: List[Target], active: List[str], inactive: List[str], reasons: dict) -> None:
    names: dict = {}
    for t in targets:
        if t.hostname:
            names.setdefault(t.ip, []).append(t.hostname)
    fmt = lambda ip: ip + (f"  ({', '.join(names[ip])})" if ip in names else "")  # noqa: E731
    with open(os.path.join(outdir, "live_hosts.txt"), "w") as fh:
        fh.write("\n".join(fmt(ip) for ip in active) + ("\n" if active else ""))
    with open(os.path.join(outdir, "not_live_hosts.txt"), "w") as fh:
        fh.write("\n".join(fmt(ip) for ip in inactive) + ("\n" if inactive else ""))
    with open(os.path.join(outdir, "host_status.csv"), "w") as fh:
        fh.write("ip,hostname,status,reason\n")
        for ip in active + inactive:
            fh.write(f"{ip},{' '.join(names.get(ip, []))},{'active' if ip in active else 'not active'},{reasons.get(ip, '')}\n")


def connect_discover(targets: List[Target], tcp_ports: List[int], workers: int = 200, timeout: float = 1.5,
                     progress: Optional[Callable[[str], None]] = None) -> Tuple[List[Service], bool]:
    """Fast TCP connect scan without nmap. Service names stay empty (checks match on port)."""
    ips = sorted({t.ip for t in targets})
    jobs = [(ip, p) for ip in ips for p in sorted(set(tcp_ports))]
    found: List[Tuple[str, int]] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for i, ((ip, p), ok) in enumerate(zip(jobs, ex.map(lambda j: _tcp_open(j[0], j[1], timeout), jobs))):
            if ok:
                found.append((ip, p))
                if progress:
                    progress(f"Discovered open port {p}/tcp on {ip}")
    names = {t.ip: t.hostname for t in targets}
    with ThreadPoolExecutor(max_workers=min(50, workers)) as ex:
        tls_flags = list(ex.map(lambda f: _is_tls(names.get(f[0], ""), f[0], f[1]), found))
    services = [Service(host=ip, port=p, proto="tcp", tunnel="ssl" if tls else "") for (ip, p), tls in zip(found, tls_flags)]
    return _attach_hostnames(services, targets), False
