"""Planning and parallel execution of checks."""
from __future__ import annotations

import os
import re
import shutil
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Tuple

from .checks import REGISTRY, Check
from .evidence import render_png, write_txt
from .models import Result, Service, Status
from .runner import Ctx, Settings, which
from .targets import Target

VHOST_CHECKS = {"tls", "http", "cors", "dirsearch", "nikto", "nuclei"}

APT_HINT = {
    "nmap": "nmap", "sslscan": "sslscan", "openssl": "openssl", "ssh-audit": "ssh-audit", "smbclient": "smbclient",
    "ldapsearch": "ldap-utils", "rpcdump": "python3-impacket", "dig": "dnsutils", "onesixtyone": "onesixtyone",
    "snmpwalk": "snmp", "curl": "curl", "nc": "netcat-traditional", "showmount": "nfs-common", "rpcinfo": "rpcbind",
    "rsync": "rsync", "redis-cli": "redis-tools", "psql": "postgresql-client", "dirsearch": "dirsearch",
    "nikto": "nikto", "nuclei": "nuclei", "rustscan": "rustscan", "naabu": "naabu", "masscan": "masscan",
}

Job = Tuple[Check, object]  # (check, Service | List[Service])


def safe_name(s: str, n: int = 80) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:n]


def plan(services: List[Service], targets: List[Target], checks: List[Check], settings: Settings,
         udp_scanned: bool) -> List[Job]:
    jobs: List[Job] = []
    for chk in checks:
        seen = set()
        if chk.per_host:
            by_host: Dict[str, List[Service]] = {}
            for s in services:
                if chk.match(s, settings):
                    by_host.setdefault(s.host, []).append(s)
            for host, svcs in by_host.items():
                uniq = {s.port: s for s in svcs}
                jobs.append((chk, list(uniq.values())))
            continue
        cands = [s for s in services if chk.match(s, settings)]
        if chk.proto == "udp" and not udp_scanned:
            # UDP not discovered (no root / connect engine): probe default port directly on every host
            for t in {(t.ip, t.hostname): t for t in targets}.values():
                for p in chk.ports[:1]:
                    cands.append(Service(host=t.ip, port=p, proto="udp", hostname=t.hostname))
        for s in cands:
            key = (s.host, s.port, s.proto, s.hostname if chk.name in VHOST_CHECKS else "")
            if key in seen:
                continue
            seen.add(key)
            jobs.append((chk, s))
    return jobs


def eligible_counts(services: List[Service], targets: List[Target], settings: Settings, udp_scanned: bool,
                    include_heavy: bool = True) -> Dict[str, int]:
    counts = {}
    for name, chk in REGISTRY.items():
        if chk.heavy and not include_heavy:
            continue
        counts[name] = len(plan(services, targets, [chk], settings, udp_scanned))
    return counts


def missing_tools(chk: Check) -> List[str]:
    return [t for t in chk.tools if not which(t)]


def run_job(job: Job, settings: Settings, outdir: str, prompt: dict, render: bool) -> Result:
    chk, target = job
    if settings.window:
        from .soc import wait_for_window
        wait_for_window(settings.window, WINDOW_NOTIFY.get("fn"))
    if settings.probe_delay:
        import time
        time.sleep(settings.probe_delay)
    if isinstance(target, list):
        first = target[0]
        res = Result(check=chk.name, host=first.host, port=0, proto="tcp", hostname=first.hostname)
    else:
        res = Result(check=chk.name, host=target.host, port=target.port, proto=target.proto, hostname=target.hostname)
    miss = missing_tools(chk)
    if miss:
        res.error = "Missing tool(s): " + ", ".join(miss) + "  (sudo apt install " + \
                    " ".join(APT_HINT.get(m, m) for m in miss) + ")"
        res.finalize()
        return res
    ctx = Ctx(res, settings)
    try:
        chk.run(ctx, target)
    except Exception as e:  # keep scanning even if one check breaks
        res.error = f"{type(e).__name__}: {e}"
        res.notes.append(traceback.format_exc(limit=3).strip().splitlines()[-1])
    res.finalize()
    if res.status not in (Status.NA,) and res.steps:
        base = os.path.join(outdir, "checks", chk.name, safe_name(res.label.replace(":", "_")))
        res.evidence_txt = write_txt(res, base + ".txt", **prompt)
        if render and res.status != Status.ERROR:
            try:
                res.evidence_png = render_png(res, base + ".png", **prompt)
            except Exception as e:  # pragma: no cover
                res.notes.append(f"PNG render failed: {e}")
        if res.evidence_png:
            render_issue_pngs(res, outdir, prompt)
            if prompt_safe(prompt):
                render_safe_pngs(res, outdir, prompt)
    return res


def render_issue_pngs(res: Result, outdir: str, prompt: dict) -> None:
    """One clean screenshot per finding, showing only that finding's evidence lines."""
    for iss in res.issues:
        fdir = os.path.join(outdir, "findings", safe_name(f"{iss.severity}_{iss.title}", 100))
        path = os.path.join(fdir, safe_name(res.label.replace(":", "_")) + f"_{res.check}.png")
        try:
            res.issue_pngs[iss.key] = render_png(res, path, only_key=iss.key, **prompt)
        except Exception:  # pragma: no cover
            os.makedirs(fdir, exist_ok=True)
            shutil.copy2(res.evidence_png, path)
            res.issue_pngs[iss.key] = path


SAFE_PNG = {"enabled": True}
WINDOW_NOTIFY: dict = {}


def prompt_safe(prompt: dict) -> bool:
    return SAFE_PNG["enabled"]


def render_safe_pngs(res: Result, outdir: str, prompt: dict) -> None:
    """Proof-of-concept screenshots for test cases that were NOT vulnerable (green box on the proof line)."""
    found = {i.key for i in res.issues}
    for t in res.tests:
        iss = t["issue"]
        if iss.key in found:
            continue
        fdir = os.path.join(outdir, "not_vulnerable", safe_name(iss.title, 100))
        path = os.path.join(fdir, safe_name(res.label.replace(":", "_")) + f"_{res.check}.png")
        try:
            res.safe_pngs[iss.key] = render_png(res, path, safe_test=t, **prompt)
        except Exception as e:  # pragma: no cover
            res.notes.append(f"Safe PoC render failed: {e}")


BACKGROUND_CHECKS = {"dirsearch", "nikto", "nuclei", "cve"}   # long-running: run in a background pool


def execute(jobs: List[Job], settings: Settings, outdir: str, workers: int, prompt: dict, render: bool = True,
            on_done: Optional[Callable[[Result], None]] = None, bg_workers: int = 0,
            on_background: Optional[Callable[[int], None]] = None) -> List[Result]:
    """Run quick checks in the main pool while long-running ones (dirsearch, nikto, nuclei, cve) run in parallel
    in a separate background pool, so they never hold up the rest of the scan."""
    results: List[Result] = []
    fg = [j for j in jobs if j[0].name not in BACKGROUND_CHECKS]
    bg = [j for j in jobs if j[0].name in BACKGROUND_CHECKS]
    ex = ThreadPoolExecutor(max_workers=max(1, workers))
    ex_bg = ThreadPoolExecutor(max_workers=max(1, bg_workers or (1 if settings.soc else 3)))
    futs = {}
    for j in bg:                       # start background jobs first so they begin immediately
        futs[ex_bg.submit(run_job, j, settings, outdir, prompt, render)] = j
    if bg and on_background:
        on_background(len(bg))
    for j in fg:
        futs[ex.submit(run_job, j, settings, outdir, prompt, render)] = j
    try:
        for f in as_completed(futs):
            r = f.result()
            results.append(r)
            if on_done:
                on_done(r)
    except KeyboardInterrupt:
        for f in futs:
            f.cancel()
        ex.shutdown(wait=False, cancel_futures=True)
        ex_bg.shutdown(wait=False, cancel_futures=True)
        raise PartialResults(results)
    ex.shutdown(wait=True)
    ex_bg.shutdown(wait=True)
    return results


class PartialResults(Exception):
    def __init__(self, results: List[Result]):
        super().__init__("interrupted")
        self.results = results
