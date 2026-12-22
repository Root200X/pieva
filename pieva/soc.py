"""SOC-friendly operation for authorised VA: identifiable traffic, activity log, scan window, low impact."""
from __future__ import annotations

import csv
import os
import socket
import threading
import time
from datetime import datetime, timedelta
from typing import Callable, List, Optional, Tuple

_lock = threading.Lock()


def source_ip_for(target_ip: str) -> str:
    """Local IP address the scanner uses to reach a target (what the SOC will see)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target_ip, 9))
            return s.getsockname()[0]
    except OSError:
        return "unknown"


def parse_window(spec: str) -> Optional[Tuple[int, int]]:
    """'22:00-06:00' -> (start_minute, end_minute)."""
    if not spec:
        return None
    a, b = spec.replace(" ", "").split("-", 1)
    to_min = lambda x: int(x.split(":")[0]) * 60 + int(x.split(":")[1] if ":" in x else 0)  # noqa: E731
    return to_min(a), to_min(b)


def in_window(win: Optional[Tuple[int, int]], now: Optional[datetime] = None) -> bool:
    if not win:
        return True
    now = now or datetime.now()
    m = now.hour * 60 + now.minute
    start, end = win
    return start <= m < end if start < end else (m >= start or m < end)


def minutes_until_open(win: Tuple[int, int], now: Optional[datetime] = None) -> int:
    now = now or datetime.now()
    m = now.hour * 60 + now.minute
    return (win[0] - m) % (24 * 60)


def wait_for_window(win: Optional[Tuple[int, int]], notify: Optional[Callable[[str], None]] = None) -> None:
    """Block until the approved scan window is open."""
    announced = False
    while not in_window(win):
        if notify and not announced:
            mins = minutes_until_open(win)
            at = (datetime.now() + timedelta(minutes=mins)).strftime("%H:%M")
            notify(f"Outside the approved scan window - paused until {at} ({mins} min). Ctrl-C to stop.")
            announced = True
        time.sleep(30)


class ActivityLog:
    """CSV log of every command PieVa sends, so the SOC can correlate alerts with the assessment."""

    HEADER = ["started", "finished", "source_ip", "target", "port", "proto", "check", "command", "exit_code"]

    def __init__(self, path: str):
        self.path = path
        if not os.path.exists(path):
            with open(path, "w", newline="", encoding="utf-8") as fh:
                csv.writer(fh).writerow(self.HEADER)

    def write(self, started: str, finished: str, source_ip: str, target: str, port: int, proto: str, check: str,
              command: str, rc) -> None:
        with _lock, open(self.path, "a", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow([started, finished, source_ip, target, port, proto, check, command, rc])


def write_curlrc(outdir: str, user_agent: str) -> str:
    """curl reads $CURL_HOME/.curlrc, so every curl probe carries the engagement User-Agent."""
    home = os.path.join(outdir, ".pieva")
    os.makedirs(home, exist_ok=True)
    with open(os.path.join(home, ".curlrc"), "w") as fh:
        fh.write(f'user-agent = "{user_agent}"\n')
    return home


def write_notice(path: str, engagement: str, project: str, source_ips: List[str], user_agent: str, targets: List[str],
                 window: str, settings_desc: str, scanner: str) -> None:
    """Plain-text notice to send to the client's SOC before the assessment starts."""
    now = datetime.now().astimezone()
    lines = [
        "VULNERABILITY ASSESSMENT - SOC NOTIFICATION",
        "=" * 46,
        f"Engagement ID      : {engagement or '-'}",
        f"Client / project   : {project or '-'}",
        f"Prepared           : {now:%Y-%m-%d %H:%M %Z}",
        f"Scanner host       : {scanner}",
        f"Source IP(s)       : {', '.join(sorted(set(source_ips))) or 'unknown'}",
        f"HTTP User-Agent    : {user_agent}",
        f"Approved window    : {window or 'not restricted'}",
        f"Scan profile       : {settings_desc}",
        "",
        "Targets in scope:",
        *[f"  - {t}" for t in targets],
        "",
        "Activity: TCP/UDP port discovery (nmap), service identification, TLS/SSH configuration review,",
        "unauthenticated service checks (SMB, LDAP, RDP, DNS, SNMP, FTP, SMTP, databases, web headers).",
        "No exploitation, no denial-of-service tests, no data modification.",
        "Expected detections: port scan / network sweep, anonymous-login attempts, failed-auth events",
        "(e.g. empty-password checks), web scanner User-Agent.",
        "",
        "A per-command activity log (scan_activity_log.csv) with timestamps is kept for alert correlation.",
    ]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
