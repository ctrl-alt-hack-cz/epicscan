"""Validate previously recorded decisions. This module has no network client."""
from __future__ import annotations

import datetime as dt
import json
import time
from pathlib import Path

from .reports import load_rejected, load_survivors

VERDICTS = ["confirmed", "false_positive", "uncertain"]
SEVERITIES = ["critical", "high", "medium", "low", "none"]

SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": VERDICTS},
        "confidence": {"type": "integer"},
        "severity": {"type": "string", "enum": SEVERITIES},
        "cwe": {"type": "string"},
        "attacker_input": {"type": "string"},
        "reasoning": {"type": "string"},
        "external_facts": {"type": "array", "items": {"type": "string"}},
        "related_issue": {"type": "string"},
    },
    "required": ["verdict", "confidence", "severity", "cwe", "attacker_input",
                 "reasoning", "external_facts", "related_issue"],
    "additionalProperties": False,
}

def _numbered(source: str) -> str:
    return "\n".join(f"{i:5d}  {line}" for i, line in enumerate(source.splitlines(), 1))


def _valid_reply(value: object) -> bool:
    """Check the closed reply shape before merging any fields into a finding."""
    if not isinstance(value, dict) or value.keys() != SCHEMA["properties"].keys():
        return False
    for key, spec in SCHEMA["properties"].items():
        item = value[key]
        if spec["type"] == "string":
            if not isinstance(item, str) or ("enum" in spec and item not in spec["enum"]):
                return False
        elif key == "confidence":
            if type(item) is not int or not 0 <= item <= 100:
                return False
        elif key == "external_facts":
            if not isinstance(item, list) or not all(isinstance(fact, str) for fact in item):
                return False
        else:
            return False
    return True


def _find_source(target_dir: str, fname: str) -> str | None:
    """Require an exact, contained path. Never guess based on a basename."""
    root = Path(target_dir).resolve()
    rel = Path(fname)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    candidate = (root / rel).resolve()
    return str(candidate) if candidate.is_relative_to(root) and candidate.is_file() else None


def replay(run_dir, replies, *, candidates="survivors", model="recorded", effort="unknown",
           prices=None):
    """Match recorded decisions by finding ID. Missing or invalid decisions are uncertain.

    Each entry has a text field with JSON, optional stop_reason, and optional usage.
    Optional prices are USD per million tokens keyed by usage field.
    """
    if candidates not in ("survivors", "rejected"):
        raise ValueError("invalid candidate set")
    if not isinstance(replies, dict):
        raise ValueError("expected decisions keyed by finding ID")
    survivors = load_rejected(run_dir) if candidates == "rejected" else load_survivors(run_dir)
    ids = {row["id"] for row in survivors}
    if len(ids) != len(survivors) or replies.keys() - ids:
        raise ValueError("duplicate candidate or unmatched reply ID")
    fields = ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
    usage = dict.fromkeys(fields, 0)
    usage.update(calls=0, refusals=0, errors=0)
    results, t_start = [], time.monotonic()
    for s in survivors:
        entry = replies.get(s["id"])
        if not isinstance(entry, dict):
            usage["errors"] += 1
            results.append({**s, "verdict": "uncertain", "error": "missing or invalid reply"})
            continue
        usage["calls"] += 1
        stats = entry.get("usage", {})
        if not isinstance(stats, dict) or any(type(stats.get(k, 0)) is not int or
                                              stats.get(k, 0) < 0 for k in fields):
            raise ValueError("invalid usage")
        for field in fields:
            usage[field] += stats.get(field, 0)
        if entry.get("stop_reason") == "refusal":
            usage["refusals"] += 1
            results.append({**s, "verdict": "uncertain", "error": "refusal"})
            continue
        try:
            v = json.loads(entry.get("text", ""))
        except (ValueError, TypeError):
            v = None
        if not _valid_reply(v):
            usage["errors"] += 1
            results.append({**s, "verdict": "uncertain", "error": "invalid reply schema"})
            continue
        results.append({**s, **v})

    cost = None if prices is None else sum(usage[k] * prices[k] for k in fields) / 1e6
    counts = {k: sum(1 for r in results if r.get("verdict") == k) for k in VERDICTS}
    report = {
        "validator": "offline", "model": model, "effort": effort, "candidates": candidates,
        "finished_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "seconds": round(time.monotonic() - t_start, 1),
        "survivors": len(survivors), "counts": counts,
        "usage": usage, "cost_usd_estimate": None if cost is None else round(cost, 4),
        "findings": results,
    }
    return report


def write_report(directory, report):
    """Write a pair of reports to a new local directory without replacing prior output."""
    out = Path(directory)
    out.mkdir(mode=0o700)
    stem = "validation-rejected" if report["candidates"] == "rejected" else "validation"
    (out / (stem + ".json")).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / (stem + ".md")).write_text(markdown(report), encoding="utf-8")


def markdown(r: dict) -> str:
    c = r["counts"]
    what = "Rejected candidates" if r.get("candidates") == "rejected" else "Survivors"
    price = "unknown" if r["cost_usd_estimate"] is None else f"USD {r['cost_usd_estimate']}"
    lines = [f"# Offline validation ({r['model']}, effort {r['effort']})", "",
             f"- {what} checked: {r['survivors']}; confirmed {c['confirmed']}, "
             f"false positive {c['false_positive']}, uncertain {c['uncertain']}",
             f"- Time {r['seconds']} s; estimated cost {price}", ""]
    for f in r["findings"]:
        lines += [f"## {f['id']}: {f['title']}", "",
                  f"- **Verdict**: {f.get('verdict')} ({f.get('confidence', '-')}%), "
                  f"severity {f.get('severity', '-')}, {f.get('cwe') or 'no CWE'}"]
        if f.get("error"):
            lines.append(f"- **Error**: {f['error']}")
        if f.get("attacker_input"):
            lines.append(f"- **Attacker input**: {f['attacker_input']}")
        if f.get("reasoning"):
            lines += ["", f["reasoning"]]
        if f.get("external_facts"):
            lines += ["", "Outside facts relied on:"] + [f"- {x}" for x in f["external_facts"]]
        if f.get("related_issue"):
            lines += ["", f"Related issue: {f['related_issue']}"]
        lines.append("")
    return "\n".join(lines)


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("replies", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--candidates", choices=("survivors", "rejected"), default="survivors")
    args = parser.parse_args()
    if not args.run_dir.is_dir():
        parser.error("input directory does not exist")
    if args.candidates == "rejected" and not (args.run_dir / "triage.json").is_file():
        parser.error("missing triage.json")
    if args.candidates == "survivors" and not (args.run_dir / "findings").is_dir():
        parser.error("missing findings directory")
    try:
        replies = json.loads(args.replies.read_text(encoding="utf-8"))
        report = replay(args.run_dir, replies, candidates=args.candidates)
        write_report(args.output, report)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(f"cannot replay ({type(exc).__name__})")
    print(json.dumps(report["counts"]))
    return int(bool(report["usage"]["errors"] or report["usage"]["refusals"]))


if __name__ == "__main__":
    raise SystemExit(main())
