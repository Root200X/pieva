"""CSV, JSON and styled Excel reporting."""
from __future__ import annotations

import csv
import json
import os
from collections import Counter, OrderedDict
from datetime import datetime
from typing import List

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from .models import SEVERITY_ORDER, Result, Service

SEV_FILL = {"Critical": "7B0000", "High": "D32F2F", "Medium": "F57C00", "Low": "FBC02D", "Info": "1976D2"}
SEV_FONT = {"Critical": "FFFFFF", "High": "FFFFFF", "Medium": "FFFFFF", "Low": "000000", "Info": "FFFFFF"}
STATUS_FILL = {"VULNERABLE": "F8D7DA", "MANUAL_VERIFICATION": "FFF3CD", "SAFE": "D4EDDA", "N/A": "E9ECEF", "ERROR": "E2E3E5"}
HEAD_FILL = PatternFill("solid", fgColor="1F2A44")
HEAD_FONT = Font(bold=True, color="FFFFFF", size=11)
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center", wrap_text=True)


def max_severity(r: Result) -> str:
    sev = [i.severity for i in r.issues]
    return min(sev, key=lambda s: SEVERITY_ORDER.get(s, 9)) if sev else ""


def aggregate_findings(results: List[Result]) -> List[dict]:
    agg: "OrderedDict[str, dict]" = OrderedDict()
    for r in results:
        for i in r.issues:
            a = agg.setdefault(i.title, {"issue": i, "hosts": [], "details": [], "evidence": [], "manual": i.manual})
            if r.label not in a["hosts"]:
                a["hosts"].append(r.label)
            for d in r.details.get(i.key, []):
                a["details"].append(f"{r.label}: {d}")
            ev = r.issue_pngs.get(i.key) or r.evidence_png
            if ev:
                a["evidence"].append(ev)
            a["manual"] = a["manual"] and i.manual
    rows = sorted(agg.values(), key=lambda a: (a["manual"], SEVERITY_ORDER.get(a["issue"].severity, 9), -a["issue"].cvss,
                                               a["issue"].title))
    return rows


def _fmt(ts: str) -> str:
    return ts.replace("T", " ")[:19] if ts else ""


def tested_at(r: Result, step: int = None) -> str:
    """Local time the test ran (a specific step, or the first-last window of the check)."""
    if step is not None and 0 <= step < len(r.steps):
        return _fmt(r.steps[step].ts or r.steps[step].started)
    starts = [s.started or s.ts for s in r.steps if (s.started or s.ts)]
    ends = [s.ts for s in r.steps if s.ts]
    if not starts:
        return ""
    a, b = _fmt(min(starts)), _fmt(max(ends) if ends else "")
    return a if not b or a == b else f"{a} → {b[11:]}"


RESULT_FILL = {"Vulnerable": "F8D7DA", "Manual Verification": "FFF3CD", "Not Vulnerable": "D4EDDA"}


def test_case_rows(results: List[Result]) -> List[dict]:
    rows = []
    for r in sorted(results, key=_sort_key):
        for t in r.tests:
            iss = t["issue"]
            st = r.test_status(iss.key)
            ev = r.issue_pngs.get(iss.key) if st != "Not Vulnerable" else r.safe_pngs.get(iss.key)
            rows.append({"r": r, "issue": iss, "status": st, "evidence": ev or r.evidence_png,
                         "details": "; ".join(r.details.get(iss.key, [])), "when": tested_at(r, t.get("step"))})
    return rows


def write_test_cases_csv(results: List[Result], path: str, outdir: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "hostname", "port", "proto", "check", "test_case", "severity_if_vulnerable", "result",
                    "tested_at", "details", "evidence"])
        for row in test_case_rows(results):
            r, i = row["r"], row["issue"]
            w.writerow([r.host, r.hostname, r.port, r.proto, r.check, i.title, i.severity, row["status"],
                        row["when"], row["details"], os.path.relpath(row["evidence"], outdir) if row["evidence"] else ""])


def write_json(results: List[Result], services: List[Service], meta: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"meta": meta, "services": [s.__dict__ for s in services],
                   "results": [r.to_dict() for r in results]}, fh, indent=1)


def load_json(path: str):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return ([Result.from_dict(r) for r in data["results"]], [Service(**s) for s in data["services"]], data.get("meta", {}))


def write_csv(results: List[Result], path: str, outdir: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "hostname", "port", "proto", "check", "status", "max_severity", "tested_at", "findings",
                    "notes", "evidence"])
        for r in sorted(results, key=_sort_key):
            w.writerow([r.host, r.hostname, r.port, r.proto, r.check, r.status.value, max_severity(r), tested_at(r),
                        " | ".join(f"[{i.severity}] {i.title}" for i in r.issues),
                        " | ".join(r.notes + ([r.error] if r.error else [])),
                        os.path.relpath(r.evidence_png, outdir) if r.evidence_png else ""])


def _sort_key(r: Result):
    try:
        ip = tuple(int(x) for x in r.host.split("."))
    except ValueError:
        ip = (999,)
    return (ip, r.hostname, r.port, r.check)


def _header(ws, cols: List[tuple], row: int = 1) -> None:
    for c, (name, width) in enumerate(cols, 1):
        cell = ws.cell(row=row, column=c, value=name)
        cell.fill, cell.font, cell.alignment, cell.border = HEAD_FILL, HEAD_FONT, CENTER, BORDER
        ws.column_dimensions[get_column_letter(c)].width = width
    ws.freeze_panes = ws.cell(row=row + 1, column=1)
    ws.auto_filter.ref = f"A{row}:{get_column_letter(len(cols))}{row}"


def _sev_cell(cell, sev: str) -> None:
    if sev in SEV_FILL:
        cell.fill = PatternFill("solid", fgColor=SEV_FILL[sev])
        cell.font = Font(bold=True, color=SEV_FONT[sev])
        cell.alignment = CENTER


def write_xlsx(results: List[Result], services: List[Service], meta: dict, path: str, outdir: str) -> None:
    wb = Workbook()
    findings = aggregate_findings(results)

    # ------------------------------------------------------------------ Summary
    ws = wb.active
    ws.title = "Summary"
    ws.sheet_view.showGridLines = False
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 50
    ws["A1"] = meta.get("title", "PieVa - Network Vulnerability Assessment Report")
    ws["A1"].font = Font(bold=True, size=18, color="1F2A44")
    ws.merge_cells("A1:F1")
    info = [("Client / Project", meta.get("project", "")), ("Scan started", meta.get("started", "")),
            ("Scan finished", meta.get("finished", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))),
            ("Tool", f"PieVa {meta.get('version', '')} by Root200X"), ("Scanner host", meta.get("scanner", "")),
            ("Engagement ID", meta.get("engagement", "")), ("Scan mode", meta.get("mode", "standard")),
            ("Source IP(s)", meta.get("source_ips", "")), ("HTTP User-Agent", meta.get("user_agent", "") or "curl default"),
            ("Approved scan window", meta.get("window", "") or "not restricted"),
            ("Targets supplied", meta.get("targets", "")),
            ("Active hosts (ping)", meta.get("hosts_active", "not checked")), ("Not active hosts", meta.get("hosts_inactive", "not checked")),
            ("Hosts with open ports", len({s.host for s in services})),
            ("Open services", len(services)), ("Checks executed", ", ".join(meta.get("checks", [])))]
    for n, (k, v) in enumerate(info, 3):
        ws.cell(row=n, column=1, value=k).font = Font(bold=True)
        ws.cell(row=n, column=2, value=str(v)).alignment = WRAP
    row = len(info) + 5
    ws.cell(row=row, column=1, value="Findings by severity").font = Font(bold=True, size=13)
    row += 1
    conf = Counter(a["issue"].severity for a in findings if not a["manual"])
    man = Counter(a["issue"].severity for a in findings if a["manual"])
    occ = Counter()
    for a in findings:
        occ[a["issue"].severity] += len(a["hosts"])
    for c, h in enumerate(["Severity", "Confirmed (unique)", "Manual verification", "Affected instances"], 1):
        cell = ws.cell(row=row, column=c, value=h)
        cell.fill, cell.font, cell.alignment, cell.border = HEAD_FILL, HEAD_FONT, CENTER, BORDER
    for col in "CD":
        ws.column_dimensions[col].width = 22
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        row += 1
        c = ws.cell(row=row, column=1, value=sev)
        _sev_cell(c, sev)
        c.border = BORDER
        for col, val in ((2, conf[sev]), (3, man[sev]), (4, occ[sev])):
            cc = ws.cell(row=row, column=col, value=val)
            cc.alignment, cc.border = CENTER, BORDER
    row += 2
    tc = test_case_rows(results)
    ws.cell(row=row, column=1, value="Test cases performed").font = Font(bold=True, size=13)
    row += 1
    for label in ("Vulnerable", "Manual Verification", "Not Vulnerable"):
        c1 = ws.cell(row=row, column=1, value=label)
        c1.fill = PatternFill("solid", fgColor=RESULT_FILL[label])
        c1.border = BORDER
        c2 = ws.cell(row=row, column=2, value=sum(1 for x in tc if x["status"] == label))
        c2.border = BORDER
        row += 1
    row += 1
    ws.cell(row=row, column=1, value="Check results by status").font = Font(bold=True, size=13)
    row += 1
    st = Counter(r.status.value for r in results)
    for s in ["VULNERABLE", "MANUAL_VERIFICATION", "SAFE", "N/A", "ERROR"]:
        c1 = ws.cell(row=row, column=1, value=s)
        c1.fill = PatternFill("solid", fgColor=STATUS_FILL[s])
        c1.border = BORDER
        c2 = ws.cell(row=row, column=2, value=st[s])
        c2.border = BORDER
        row += 1
    row += 1
    ws.cell(row=row, column=1, value="For authorised security testing only. Validate MANUAL_VERIFICATION items before reporting.").font = Font(italic=True, color="666666")

    # ------------------------------------------------------------------ Findings
    wf = wb.create_sheet("Findings")
    cols = [("S.No", 6), ("Vulnerability", 42), ("Severity", 11), ("CVSS v3.1", 9), ("Status", 14),
            ("Affected Host(s)", 30), ("Count", 7), ("Details", 50), ("Description", 60), ("Remediation", 60),
            ("Evidence", 30)]
    _header(wf, cols)
    for n, a in enumerate(findings, 1):
        i = a["issue"]
        vals = [n, i.title, i.severity, i.cvss, "Manual Verification" if a["manual"] else "Confirmed",
                "\n".join(a["hosts"]), len(a["hosts"]), "\n".join(a["details"][:40]), i.description, i.remediation,
                os.path.relpath(a["evidence"][0], outdir) if a["evidence"] else ""]
        for c, v in enumerate(vals, 1):
            cell = wf.cell(row=n + 1, column=c, value=v)
            cell.alignment, cell.border = WRAP, BORDER
        _sev_cell(wf.cell(row=n + 1, column=3), i.severity)
        sc = wf.cell(row=n + 1, column=5)
        sc.fill = PatternFill("solid", fgColor=STATUS_FILL["MANUAL_VERIFICATION" if a["manual"] else "VULNERABLE"])
        if a["evidence"]:
            ev = wf.cell(row=n + 1, column=11)
            ev.hyperlink = os.path.relpath(a["evidence"][0], os.path.dirname(path))
            ev.font = Font(color="0563C1", underline="single")

    # ------------------------------------------------------------------ Host results
    wh = wb.create_sheet("Host Results")
    cols = [("Host", 16), ("Hostname", 24), ("Port", 7), ("Proto", 6), ("Check", 13), ("Status", 22),
            ("Tested At", 24), ("Findings", 70), ("Notes / Errors", 40), ("Evidence", 34)]
    _header(wh, cols)
    for n, r in enumerate(sorted(results, key=_sort_key), 2):
        vals = [r.host, r.hostname, r.port or "", r.proto, r.check, r.status.value, tested_at(r),
                "\n".join(f"[{i.severity}] {i.title}" for i in r.issues),
                "\n".join(r.notes + ([r.error] if r.error else [])),
                os.path.relpath(r.evidence_png, outdir) if r.evidence_png else ""]
        for c, v in enumerate(vals, 1):
            cell = wh.cell(row=n, column=c, value=v)
            cell.alignment, cell.border = WRAP, BORDER
        wh.cell(row=n, column=6).fill = PatternFill("solid", fgColor=STATUS_FILL.get(r.status.value, "FFFFFF"))
        if r.evidence_png:
            ev = wh.cell(row=n, column=10)
            ev.hyperlink = os.path.relpath(r.evidence_png, os.path.dirname(path))
            ev.font = Font(color="0563C1", underline="single")

    # ------------------------------------------------------------------ Test cases (every host x test case)
    wt = wb.create_sheet("Test Cases")
    cols = [("S.No", 6), ("Host", 16), ("Hostname", 22), ("Port", 7), ("Check", 12), ("Test Case", 50),
            ("Severity (if vulnerable)", 13), ("Result", 18), ("Tested At", 20), ("Details", 45), ("PoC Evidence", 40)]
    _header(wt, cols)
    for n, row in enumerate(tc, 1):
        r, i = row["r"], row["issue"]
        ev = row["evidence"]
        vals = [n, r.host, r.hostname, r.port or "", r.check, i.title, i.severity, row["status"], row["when"],
                row["details"],
                os.path.relpath(ev, outdir) if ev else ""]
        for c, v in enumerate(vals, 1):
            cell = wt.cell(row=n + 1, column=c, value=v)
            cell.alignment, cell.border = WRAP, BORDER
        _sev_cell(wt.cell(row=n + 1, column=7), i.severity)
        wt.cell(row=n + 1, column=8).fill = PatternFill("solid", fgColor=RESULT_FILL[row["status"]])
        if ev:
            e = wt.cell(row=n + 1, column=11)
            e.hyperlink = os.path.relpath(ev, os.path.dirname(path))
            e.font = Font(color="0563C1", underline="single")

    # ------------------------------------------------------------------ Not vulnerable (aggregated)
    wn = wb.create_sheet("Not Vulnerable")
    cols = [("S.No", 6), ("Test Case", 50), ("Check", 12), ("Hosts Tested - Not Vulnerable", 34), ("Count", 7),
            ("PoC Evidence", 45)]
    _header(wn, cols)
    agg: "OrderedDict[str, dict]" = OrderedDict()
    for row in tc:
        if row["status"] != "Not Vulnerable":
            continue
        a = agg.setdefault(row["issue"].title, {"check": row["r"].check, "hosts": [], "ev": []})
        if row["r"].label not in a["hosts"]:
            a["hosts"].append(row["r"].label)
        if row["evidence"]:
            a["ev"].append(row["evidence"])
    for n, (title, a) in enumerate(sorted(agg.items()), 1):
        vals = [n, title, a["check"], "\n".join(a["hosts"]), len(a["hosts"]),
                "\n".join(os.path.relpath(e, outdir) for e in a["ev"][:10])]
        for c, v in enumerate(vals, 1):
            cell = wn.cell(row=n + 1, column=c, value=v)
            cell.alignment, cell.border = WRAP, BORDER
        wn.cell(row=n + 1, column=2).fill = PatternFill("solid", fgColor=RESULT_FILL["Not Vulnerable"])
        if a["ev"]:
            e = wn.cell(row=n + 1, column=6)
            e.hyperlink = os.path.relpath(a["ev"][0], os.path.dirname(path))
            e.font = Font(color="0563C1", underline="single")

    # ------------------------------------------------------------------ Services
    wsv = wb.create_sheet("Services")
    cols = [("Host", 16), ("Hostname", 24), ("Port", 7), ("Proto", 6), ("Service", 16), ("Product", 30),
            ("Version", 20), ("TLS", 6)]
    _header(wsv, cols)
    seen = set()
    n = 1
    for s in sorted(services, key=lambda s: (s.host, s.port)):
        k = (s.host, s.hostname, s.port, s.proto)
        if k in seen:
            continue
        seen.add(k)
        n += 1
        for c, v in enumerate([s.host, s.hostname, s.port, s.proto, s.name, s.product, s.version,
                               "yes" if s.is_tls else ""], 1):
            cell = wsv.cell(row=n, column=c, value=v)
            cell.border = BORDER
    wb.save(path)
