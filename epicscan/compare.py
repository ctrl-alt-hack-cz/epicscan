"""Evaluate the two planted labels in the synthetic greet fixture."""
import json
import os
import subprocess
import tempfile
from pathlib import Path
from collections import Counter
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .reports import load_survivors

EXPECTED = ("bounded-copy-check", "literal-format-check")
LABELS = (*EXPECTED, "unclassified")


def classify(title):
    """Match titles only. Never count incidental mentions in report bodies."""
    title = title.lower()
    copy = any(x in title for x in ("strcpy", "buffer overflow", "buffer overrun", "stack overflow"))
    fmt = any(x in title for x in ("printf", "format string", "format-string"))
    if copy == fmt:
        return "unclassified"
    return EXPECTED[0] if copy else EXPECTED[1]


def fixture_labels(folder):
    """Read only a completed single-file smoke run, and return no free text."""
    manifest = json.loads((folder / "epicscan-manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("status") != "completed" or manifest.get("target_id") != "smoke-fixture"
            or manifest.get("files_scanned") != 1 or manifest.get("error_files") != 0):
        raise ValueError("expected a completed single-file smoke run")
    rows = load_survivors(str(folder))
    files = list((folder / "findings").glob("VULN-*.md"))
    if len(files) != len(rows) or any(row["file"] != "smoke.c" for row in rows):
        raise ValueError("unexpected fixture records")
    triage = folder / "triage.json"
    if not triage.is_file():
        raise ValueError("missing triage evidence")
    decisions = json.loads(triage.read_text(encoding="utf-8"))
    if not isinstance(decisions, list) or not all(isinstance(d, dict) for d in decisions):
        raise ValueError("invalid triage evidence")
    approved = Counter((d.get("file"), d.get("finding_title")) for d in decisions
                       if d.get("verdict") == "VALID")
    if approved != Counter((r["file"], r["title"]) for r in rows):
        raise ValueError("triage and surviving reports disagree")
    return [classify(row["title"]) for row in rows]


def snapshot(labels):
    if type(labels) is not list or len(labels) > 100 or any(x not in LABELS for x in labels):
        raise ValueError("invalid fixture labels")
    return {key: labels.count(key) for key in LABELS}


def compare(before, after, reviewer=None):
    """A reviewer may flag a mismatch, but cannot override missing evidence."""
    counts = {"before": snapshot(before), "after": snapshot(after)}
    clean = all(c == dict.fromkeys(EXPECTED, 1) | {"unclassified": 0}
                for c in counts.values())
    result = dict(counts, same=counts["before"] == counts["after"], passed=clean)
    if reviewer is not None:
        review = reviewer(json.loads(json.dumps(counts)))
        validate_review(review)
        result["review"] = review
        result["passed"] = clean and review["verdict"] == "pass"
    return result


VERDICTS = ("pass", "fail", "uncertain")
REASONS = ("both_complete", "missing", "extra", "ambiguous")


def validate_review(review):
    if (not isinstance(review, dict) or set(review) != {"verdict", "reason"}
            or review["verdict"] not in VERDICTS or review["reason"] not in REASONS
            or (review["verdict"] == "pass") != (review["reason"] == "both_complete")):
        raise ValueError("invalid reviewer decision")


SCHEMA = {
    "type": "object",
    "properties": {"verdict": {"type": "string", "enum": list(VERDICTS)},
                   "reason": {"type": "string", "enum": list(REASONS)}},
    "additionalProperties": False, "required": ["verdict", "reason"],
}


def validate_counts(counts):
    if set(counts) != {"before", "after"}:
        raise ValueError("invalid comparison")
    for row in counts.values():
        if set(row) != set(LABELS) or any(type(v) is not int or not 0 <= v <= 100
                                         for v in row.values()):
            raise ValueError("invalid counts")


def codex_reviewer(counts):
    """Ask the signed-in Codex CLI for a structured decision on six counts."""
    validate_counts(counts)
    prompt = ("Review synthetic test counts only. Do not call tools, read files, run commands, "
              "or delegate. Require exactly one of each expected check and zero unclassified "
              "in BOTH runs for pass/both_complete. Fail for missing or extra results. Treat "
              "ambiguity as uncertain. Data: " + json.dumps(counts, sort_keys=True))
    with tempfile.TemporaryDirectory() as work:
        schema = Path(work) / "schema.json"
        decision = Path(work) / "decision.json"
        schema.write_text(json.dumps(SCHEMA), encoding="utf-8")
        subprocess.run(["codex", "exec", "--ephemeral", "--no-subagents",
                        "--skip-git-repo-check", "--sandbox", "read-only",
                        "--output-schema", str(schema), "-o", str(decision), prompt],
                       cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=120)
        result = json.loads(decision.read_text(encoding="utf-8"))
        validate_review(result)
        return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def openai_reviewer(model, *, transport=None):
    """Responses API adapter. The prompt contains six integer counts only."""
    def review(counts):
        validate_counts(counts)
        key = os.environ.get("OPENAI_API_KEY")
        if not key or not model:
            raise ValueError("OpenAI configuration missing")
        payload = {
            "model": model, "store": False,
            "instructions": ("Compare two synthetic test results. Pass with both_complete only "
                             "if BOTH have exactly one of each expected check and zero unclassified. "
                             "Fail for missing or extra, uncertain for ambiguous data."),
            "input": json.dumps(counts, sort_keys=True),
            "text": {"format": {"type": "json_schema", "name": "fixture_review",
                                "strict": True, "schema": SCHEMA}},
        }
        request = Request("https://api.openai.com/v1/responses", json.dumps(payload).encode(),
                          {"Content-Type": "application/json", "Authorization": "Bearer " + key})
        send = transport or build_opener(NoRedirect()).open
        with send(request, timeout=60) as response:
            data = json.load(response)
        blocks = [b for m in data["output"] if m["type"] == "message" for b in m["content"]]
        if data.get("status") != "completed" or len(blocks) != 1 or blocks[0]["type"] != "output_text":
            raise ValueError("provider did not return one completed decision")
        decision = json.loads(blocks[0]["text"])
        validate_review(decision)
        return decision
    return review
