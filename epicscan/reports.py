"""Offline readers for EpicScan report folders. No provider calls."""
from __future__ import annotations

import glob
import json
import os
import re


def _section(md: str, heading: str) -> str:
    """Extract a level-two section, ignoring headings and separators inside examples."""
    body = []
    collecting = False
    fence = ""
    for line in md.splitlines():
        stripped = line.strip()
        if fence:
            if len(stripped) >= len(fence) and not stripped.strip(fence[0]):
                fence = ""
        elif marker := re.match(r"^(`{3,}|~{3,})", stripped):
            fence = marker.group(1)
        elif collecting and (line.startswith("## ") or line.rstrip() == "---"):
            break
        elif not collecting and line.rstrip() == f"## {heading}":
            collecting = True
            continue
        if collecting:
            body.append(line)
    return "\n".join(body).strip()


def _triage_rows(run_dir: str):
    """Skip broken metadata without discarding other candidates in this run."""
    try:
        with open(os.path.join(run_dir, "triage.json"), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return
    if not isinstance(data, list):
        return
    for row in data:
        if not isinstance(row, dict):
            continue
        fname, title = row.get("file"), row.get("finding_title")
        if not isinstance(fname, str) or not fname.strip() or "\x00" in fname:
            continue
        if not isinstance(title, str) or not title.strip():
            continue
        reasoning = row.get("reasoning")
        yield (row.get("verdict"), fname, title.strip(),
               reasoning[:4000] if isinstance(reasoning, str) else "")


def load_survivors(run_dir: str) -> list[dict]:
    """Survivors = findings/VULN-*.md written by nano-analyzer for VALID triage verdicts."""
    arbiter = {(fname, title): reasoning
               for verdict, fname, title, reasoning in _triage_rows(run_dir)
               if verdict == "VALID"}
    out = []
    for path in sorted(glob.glob(os.path.join(run_dir, "findings", "VULN-*.md"))):
        with open(path, encoding="utf-8") as fh:
            md = fh.read()
        head = re.match(r"# (VULN-\d+): (.*)", md)
        fm = re.search(r"\*\*File\*\*: `([^`]+)`", md)
        if not head or not fm:
            continue
        vid, title, fname = head.group(1), head.group(2).strip(), fm.group(1)
        out.append({
            "id": vid, "title": title, "file": fname,
            "scanner_finding": _section(md, "Scanner finding")[:4000],
            "arbiter_reasoning": arbiter.get((fname, title), ""),
        })
    return out


def _report_excerpt(run_dir: str, fname: str, title: str) -> str:
    """Read the producer's flattened filename and prefer the complete title."""
    if not title.strip():
        return ""
    canonical = fname.replace("/", "_").replace("\\", "_") + ".json"
    try:
        with open(os.path.join(run_dir, canonical), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return ""
    # Different source paths can flatten to the same report name.
    if not isinstance(data, dict) or data.get("display_name", fname) != fname:
        return ""
    report = data.get("report")
    if not isinstance(report, str):
        return ""
    i = report.find(title)
    if i < 0 and len(title) > 40:
        i = report.find(title[:40])
    return report[i:i + 2500].strip() if i >= 0 else ""


def load_rejected(run_dir: str) -> list[dict]:
    """Candidates explicitly marked INVALID or UNCERTAIN by local triage."""
    out = []
    for verdict, fname, title, reasoning in _triage_rows(run_dir):
        if verdict not in ("INVALID", "UNCERTAIN"):
            continue
        out.append({
            "id": f"REJ-{len(out) + 1:03d}", "title": title, "file": fname,
            "local_verdict": verdict,
            "scanner_finding": _report_excerpt(run_dir, fname, title) or title,
            "arbiter_reasoning": reasoning,
        })
    return out
