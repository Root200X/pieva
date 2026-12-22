"""Port and service discovery (nmap engine with a pure-Python fallback)."""
from __future__ import annotations

import os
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
                                  or "QUITTING" in line or "requires root" in line or "Discovered open port" in line):
            progress(line)
    return proc.wait()


def nmap_discover(targets: List[Target], tcp_ports: List[int], udp_ports: List[int], outdir: str,
                  is_root: bool, timing: str = "4", progress: Optional[Callable[[str], None]] = None,
                  version_detect: bool = True, min_rate: int = 1500, max_rate: int = 0) -> Tuple[List[Service], bool]:
    """Returns (services, udp_scanned)."""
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
    # Phase 1: fast sweep of every requested port (all 65535 by default)
    sweep_xml = os.path.join(outdir, "nmap_tcp_allports.xml")
    if progress:
        progress(f"Phase 1: sweeping {len(tcp_ports)} TCP ports on {len(ips)} host(s)")
    _run_nmap(["nmap", "-v", "-Pn", "-n", scan, "--open", f"-T{timing}", "--min-rate", str(min_rate), "--max-retries", "2",
               "--stats-every", "30s", *rate, "-p", compress_ports(tcp_ports), "-oX", sweep_xml,
               "-oN", os.path.join(outdir, "nmap_tcp_allports.txt"), "-iL", tfile], progress)
    open_svcs = parse_nmap_xml(sweep_xml, "tcp")
    # Phase 2: service/version detection only on the open ports
    tcp_xml = os.path.join(outdir, "nmap_tcp.xml")
    if open_svcs and version_detect:
        live = sorted({s.host for s in open_svcs})
        lfile = os.path.join(outdir, "hosts_with_open_ports.txt")
        with open(lfile, "w") as fh:
            fh.write("\n".join(live) + "\n")
        ports = sorted({s.port for s in open_svcs})
        if progress:
            progress(f"Phase 2: service detection on {len(ports)} open port(s) across {len(live)} host(s)")
        _run_nmap(["nmap", "-Pn", "-n", scan, "-sV", "--version-light", "--open", f"-T{timing}", "--max-retries", "2",
                   "--stats-every", "30s", *rate, "-p", compress_ports(ports), "-oX", tcp_xml,
                   "-oN", os.path.join(outdir, "nmap_tcp.txt"), "-iL", lfile], progress)
        detected = parse_nmap_xml(tcp_xml, "tcp")
        found = {(s.host, s.port) for s in detected}
        services += detected + [s for s in open_svcs if (s.host, s.port) not in found]
    else:
        services += open_svcs
    udp_scanned = False
    if udp_ports and is_root:
        udp_xml = os.path.join(outdir, "nmap_udp.xml")
        uargs = ["nmap", "-Pn", "-n", "-sU", "-sV", "--version-intensity", "0", "--open", f"-T{timing}",
                 "--max-retries", "1", "--stats-every", "20s", *rate, "-p", compress_ports(udp_ports), "-oX", udp_xml,
                 "-oN", os.path.join(outdir, "nmap_udp.txt"), "-iL", tfile]
        _run_nmap(uargs, progress)
        services += parse_nmap_xml(udp_xml, "udp")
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
