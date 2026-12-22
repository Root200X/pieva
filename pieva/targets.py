"""Target parsing: IPs, hostnames, CIDR, ranges, host:port, files."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

MAX_EXPAND = 65536


@dataclass
class Target:
    ip: str
    hostname: str = ""
    extra_ports: Set[int] = field(default_factory=set)

    @property
    def name(self) -> str:
        return self.hostname or self.ip


def _expand_range(spec: str) -> Optional[List[str]]:
    # 10.0.0.1-50  or 10.0.0.1-10.0.0.50
    m = re.match(r"^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$", spec)
    if m:
        a, b = int(m.group(2)), int(m.group(3))
        return [f"{m.group(1)}{i}" for i in range(a, b + 1) if 0 <= i <= 255]
    m = re.match(r"^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$", spec)
    if m:
        a, b = int(ipaddress.ip_address(m.group(1))), int(ipaddress.ip_address(m.group(2)))
        if b - a > MAX_EXPAND:
            raise ValueError(f"Range {spec} too large")
        return [str(ipaddress.ip_address(i)) for i in range(a, b + 1)]
    return None


def _strip_url(s: str) -> Tuple[str, Optional[int]]:
    m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?([^/\s]+)", s, re.I)
    hostport = m.group(1) if m else s
    scheme_port = None
    if s.lower().startswith("https://"):
        scheme_port = 443
    elif s.lower().startswith("http://"):
        scheme_port = 80
    if hostport.startswith("["):  # [v6]:port
        h, _, rest = hostport[1:].partition("]")
        return h, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else scheme_port
    if hostport.count(":") == 1:
        h, p = hostport.split(":")
        if p.isdigit():
            return h, int(p)
    return hostport, scheme_port


def parse_targets(items: List[str], resolve: bool = True) -> Tuple[List[Target], List[str]]:
    """Return (targets, warnings)."""
    out: Dict[str, Target] = {}
    warnings: List[str] = []
    for raw in items:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        for tok in re.split(r"[,\s]+", raw):
            if not tok:
                continue
            try:
                if "/" in tok and not tok.lower().startswith(("http://", "https://")):
                    net = ipaddress.ip_network(tok, strict=False)
                    if net.num_addresses > MAX_EXPAND:
                        warnings.append(f"Skipping {tok}: larger than /16")
                        continue
                    hosts = list(net.hosts()) or [net.network_address]
                    for ip in hosts:
                        out.setdefault(f"{ip}|", Target(str(ip)))
                    continue
                rng = _expand_range(tok)
                if rng:
                    for ip in rng:
                        out.setdefault(f"{ip}|", Target(ip))
                    continue
                host, port = _strip_url(tok)
                try:
                    ip = str(ipaddress.ip_address(host))
                    hostname = ""
                except ValueError:
                    hostname = host.lower()
                    if not resolve:
                        ip = hostname
                    else:
                        try:
                            ip = socket.gethostbyname(hostname)
                        except socket.gaierror:
                            warnings.append(f"Could not resolve {hostname}")
                            continue
                key = f"{ip}|{hostname}"
                t = out.setdefault(key, Target(ip, hostname))
                if port:
                    t.extra_ports.add(port)
            except ValueError as e:
                warnings.append(f"Invalid target {tok}: {e}")
    return list(out.values()), warnings


def load_target_file(path: str) -> List[str]:
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
