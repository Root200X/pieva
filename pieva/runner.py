"""Command execution helpers used by the checks."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from datetime import datetime
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Union

from .models import Result, Step

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\r")

# Kali ships some tools under different names; first match wins.
TOOL_ALIASES: Dict[str, List[str]] = {
    "rpcdump": ["impacket-rpcdump", "rpcdump.py", "rpcdump"],
    "nc": ["nc", "ncat", "netcat"],
    "ssh-audit": ["ssh-audit", "ssh-audit.py"],
    "dirsearch": ["dirsearch", "dirsearch.py"],
}

_which_cache: Dict[str, Optional[str]] = {}


def which(name: str) -> Optional[str]:
    if name not in _which_cache:
        found = None
        for cand in TOOL_ALIASES.get(name, [name]):
            found = shutil.which(cand)
            if found:
                break
        _which_cache[name] = found
    return _which_cache[name]


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


@dataclass
class Settings:
    timeout: int = 60
    dirsearch_time: int = 300   # max seconds per URL for dirsearch (--dirsearch-time)
    domain: str = ""
    wordlist: str = ""
    snmp_communities: str = ""
    http_ports: List[int] = field(default_factory=list)
    dirsearch_ports: List[int] = field(default_factory=list)
    cors_ports: List[int] = field(default_factory=list)
    outdir: str = ""
    nuclei_severity: str = "low,medium,high,critical"
    is_root: bool = hasattr(os, "geteuid") and os.geteuid() == 0
    # SOC-friendly / identification
    user_agent: str = ""          # sent by curl, nuclei, nikto, dirsearch
    curl_home: str = ""           # dir holding .curlrc with the User-Agent
    activity_log: object = None   # soc.ActivityLog
    source_ips: dict = field(default_factory=dict)  # target ip -> local source ip
    probe_delay: float = 0.0      # pause before each check (seconds)
    window: object = None         # approved scan window (start_min, end_min)
    soc: bool = False


class Ctx:
    """Execution context handed to a check for one service."""

    def __init__(self, result: Result, settings: Settings):
        self.result = result
        self.settings = settings

    # ------------------------------------------------------------------ tools
    def tool(self, name: str) -> Optional[str]:
        return which(name)

    def need(self, *names: str) -> Optional[str]:
        """Return the name of the first missing tool, or None if all present."""
        for n in names:
            if not which(n):
                return n
        return None

    # -------------------------------------------------------------- execution
    def run(self, cmd: Union[str, Sequence[str]], timeout: Optional[int] = None,
            shell: bool = False, display: Optional[str] = None, record: bool = True,
            stdin: Optional[str] = None, env_extra: Optional[dict] = None) -> Step:
        """Run a command, capture combined output, optionally record as evidence."""
        timeout = timeout or self.settings.timeout
        if isinstance(cmd, str) and not shell:
            argv = shlex.split(cmd)
        else:
            argv = cmd
        if not shell and argv:
            argv = list(argv)
            real = which(argv[0])
            if real:
                argv[0] = os.path.basename(real)
        shown = display or (cmd if shell else " ".join(shlex.quote(a) for a in argv))
        env = dict(os.environ, TERM="xterm-256color", COLUMNS="160")
        env.pop("NO_COLOR", None)
        if self.settings.curl_home:
            env["CURL_HOME"] = self.settings.curl_home
        if env_extra:
            env.update(env_extra)
        started = datetime.now().astimezone().isoformat(timespec="seconds")
        try:
            proc = subprocess.run(
                argv, shell=shell, capture_output=True, text=True, errors="replace",
                timeout=timeout, env=env, input=stdin if stdin is not None else "",
                executable="/bin/bash" if shell else None,
            )
            out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr and proc.stderr.strip() else "")
            rc = proc.returncode
        except subprocess.TimeoutExpired as e:
            partial = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            out = partial + f"\n[!] Command timed out after {timeout}s"
            rc = -1
        except FileNotFoundError as e:
            out = f"[!] {e}"
            rc = 127
        step = Step(cmd=shown, output=strip_ansi(out).rstrip(), rc=rc, started=started,
                    ts=datetime.now().astimezone().isoformat(timespec="seconds"),
                    ansi=out.rstrip() if "\x1b[" in out else "")
        if record:
            self.result.steps.append(step)
        log = self.settings.activity_log
        if log is not None:
            r = self.result
            log.write(started, step.ts, self.settings.source_ips.get(r.host, ""), r.hostname or r.host, r.port,
                      r.proto, r.check, shown, rc)
        return step

    def sh(self, script: str, timeout: Optional[int] = None, display: Optional[str] = None) -> Step:
        return self.run(script, timeout=timeout, shell=True, display=display)

    @property
    def ua_arg(self) -> str:
        return self.settings.user_agent.replace("'", "")

    def nmap(self, args: str, timeout: Optional[int] = None) -> Step:
        """Run an nmap NSE-style probe against the current service."""
        r = self.result
        udp = "-sU " if r.proto == "udp" else ""
        cmd = f"nmap -Pn -n {udp}-p {r.port} {args} {self.target}"
        return self.run(cmd, timeout=timeout or max(self.settings.timeout, 120))

    def note(self, text: str) -> None:
        self.result.notes.append(text)

    def fail(self, text: str) -> None:
        self.result.error = text

    # ------------------------------------------------------------ properties
    @property
    def target(self) -> str:
        return self.result.hostname or self.result.host

    @property
    def ip(self) -> str:
        return self.result.host

    @property
    def port(self) -> int:
        return self.result.port
