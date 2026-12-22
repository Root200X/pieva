"""Core data structures shared by every PieVa module."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Dict, List, Optional


class Status(str, Enum):
    VULNERABLE = "VULNERABLE"
    MANUAL = "MANUAL_VERIFICATION"
    SAFE = "SAFE"
    NA = "N/A"
    ERROR = "ERROR"


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


@dataclass
class Issue:
    """A vulnerability definition (catalog entry)."""
    key: str
    title: str
    severity: str           # Critical / High / Medium / Low / Info
    cvss: float
    description: str
    remediation: str
    manual: bool = False    # True = needs manual verification, not a confirmed finding


@dataclass
class Service:
    host: str               # IP address
    port: int
    proto: str = "tcp"      # tcp / udp
    name: str = ""          # nmap service name (http, ssh, ...)
    product: str = ""
    version: str = ""
    tunnel: str = ""        # "ssl" when nmap detected TLS
    hostname: str = ""      # user-supplied hostname (used for SNI / Host header)

    @property
    def target(self) -> str:
        """Name to use when talking to the service (hostname if known, else IP)."""
        return self.hostname or self.host

    @property
    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version) if x)

    @property
    def is_tls(self) -> bool:
        return self.tunnel == "ssl" or self.name in ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps")


@dataclass
class Step:
    """One command executed as evidence."""
    cmd: str
    output: str
    rc: Optional[int] = None
    started: str = ""   # local ISO time the command started
    ts: str = ""        # local ISO time the command finished (screenshot clock)
    ansi: str = ""      # raw output with the tool's own colours (rendered in screenshots)


@dataclass
class Result:
    check: str
    host: str
    port: int
    proto: str = "tcp"
    hostname: str = ""
    status: Status = Status.SAFE
    issues: List[Issue] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    steps: List[Step] = field(default_factory=list)
    # highlight marks: [step_index (-1 = any), regex, issue_key, "red"|"yellow"]
    marks: List[list] = field(default_factory=list)
    details: Dict[str, List[str]] = field(default_factory=dict)  # issue key -> extra detail lines
    error: str = ""
    evidence_png: str = ""
    evidence_txt: str = ""
    issue_pngs: Dict[str, str] = field(default_factory=dict)  # issue key -> per-finding PNG
    # test cases performed: {"issue": Issue, "step": int, "safe": [regex...]} (safe = proof of not vulnerable)
    tests: List[dict] = field(default_factory=list)
    safe_pngs: Dict[str, str] = field(default_factory=dict)   # issue key -> not-vulnerable PoC PNG

    @property
    def label(self) -> str:
        name = self.hostname or self.host
        return f"{name}:{self.port}" if self.port else name

    def add(self, issue: Issue, *marks: str, detail: Optional[str] = None) -> None:
        if all(i.key != issue.key for i in self.issues):
            self.issues.append(issue)
        if detail:
            self.details.setdefault(issue.key, []).append(detail)
        step = len(self.steps) - 1
        kind = "yellow" if issue.manual else "red"
        for m in marks:
            if m:
                self.marks.append([step, m, issue.key, kind])
        if all(t["issue"].key != issue.key for t in self.tests):
            self.tests.append({"issue": issue, "step": step, "safe": []})

    def tested(self, issue: Issue, *safe: str) -> None:
        """Record that a test case was performed on the latest step; `safe` regexes prove it is not vulnerable."""
        step = len(self.steps) - 1
        for t in self.tests:
            if t["issue"].key == issue.key:
                t["safe"].extend(x for x in safe if x)
                return
        self.tests.append({"issue": issue, "step": step, "safe": [x for x in safe if x]})

    def test_status(self, key: str) -> str:
        for i in self.issues:
            if i.key == key:
                return "Manual Verification" if i.manual else "Vulnerable"
        return "Not Vulnerable"

    def finalize(self) -> None:
        if self.status in (Status.NA,):
            return
        if any(not i.manual for i in self.issues):
            self.status = Status.VULNERABLE
        elif self.issues:
            self.status = Status.MANUAL
        elif self.error:
            self.status = Status.ERROR
        else:
            self.status = Status.SAFE

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Result":
        d = dict(d)
        d["status"] = Status(d["status"])
        d["issues"] = [Issue(**i) for i in d.get("issues", [])]
        d["steps"] = [Step(**s) for s in d.get("steps", [])]
        d["tests"] = [{**t, "issue": Issue(**t["issue"])} for t in d.get("tests", [])]
        return cls(**d)
