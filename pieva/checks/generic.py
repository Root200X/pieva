"""Generic service version disclosure for ANY open port not already covered by a protocol check."""
from __future__ import annotations

import re

from .base import REGISTRY, Check, register
from .infra import BANNER_DISCLOSURE

# checks that already report version disclosure for the services they match
VERSION_COVERED = ("ssh", "http", "ftp", "smtp", "mysql", "postgres", "oracle", "mssql", "cleartext", "sip")


@register
class VersionCheck(Check):
    name = "version"
    title = "Service version disclosure on any other open port (nmap -sV)"
    tools = ("nmap",)

    def match(self, svc, settings):
        if svc.proto not in ("tcp", "udp"):
            return False
        if not re.search(r"\d", f"{svc.product} {svc.version}"):
            return False
        return not any(REGISTRY[n].match(svc, settings) for n in VERSION_COVERED if n in REGISTRY)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("-sV").output
        line = re.search(rf"^{svc.port}/{svc.proto}\s+open\S*\s+(\S+)\s*(.*)$", out, re.M)
        r.tested(BANNER_DISCLOSURE, rf"^{svc.port}/{svc.proto}\s+open")
        if line and re.search(r"\d", line.group(2)):
            r.add(BANNER_DISCLOSURE, rf"^{svc.port}/{svc.proto}\s+open",
                  detail=f"{svc.port}/{svc.proto} {line.group(1)} {line.group(2).strip()}")
        elif not line:
            r.status = r.status.NA
