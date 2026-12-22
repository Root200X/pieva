"""Base class and registry for PieVa checks."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ..models import Issue, Service
from ..runner import Ctx

REGISTRY: Dict[str, "Check"] = {}


def register(cls):
    inst = cls()
    REGISTRY[inst.name] = inst
    return cls


def issue(key: str, title: str, severity: str, cvss: float, description: str,
          remediation: str, manual: bool = False) -> Issue:
    return Issue(key, title, severity, cvss, description, remediation, manual)


class Check:
    name: str = ""                  # short id used on the CLI (e.g. "tls")
    title: str = ""                 # menu title
    proto: str = "tcp"
    ports: Tuple[int, ...] = ()     # default ports
    services: Tuple[str, ...] = ()  # nmap service names that map to this check
    tools: Tuple[str, ...] = ()     # required external tools (any missing -> ERROR)
    heavy: bool = False             # slow/noisy: excluded from "all" unless --heavy
    per_host: bool = False          # run once per host with every open port
    category: str = "network"

    # ---------------------------------------------------------------- match
    def match(self, svc: Service, settings) -> bool:
        if svc.proto != self.proto:
            return False
        if self.services and svc.name and any(svc.name == s or svc.name.startswith(s + "-") for s in self.services):
            return True
        return svc.port in self.ports

    # ------------------------------------------------------------------ run
    def run(self, ctx: Ctx, svc: Service) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    # -------------------------------------------------------------- helpers
    @staticmethod
    def find(pattern: str, text: str, flags=re.I | re.M) -> Optional[re.Match]:
        return re.search(pattern, text, flags)

    @staticmethod
    def findall(pattern: str, text: str, flags=re.I | re.M) -> List:
        return re.findall(pattern, text, flags)


def http_url(svc: Service, path: str = "/") -> str:
    if svc.tunnel == "ssl" or svc.name in ("https", "https-alt", "ssl/http"):
        scheme = "https"
    elif svc.name:
        scheme = "http"
    else:
        scheme = "https" if svc.port in TLS_HTTP_PORTS else "http"
    default = 443 if scheme == "https" else 80
    host = svc.target
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = "" if svc.port == default else f":{svc.port}"
    return f"{scheme}://{host}{port}{path}"


TLS_HTTP_PORTS = {443, 4443, 8443, 9443, 10443, 8834, 7443, 6443, 5986, 10250}
