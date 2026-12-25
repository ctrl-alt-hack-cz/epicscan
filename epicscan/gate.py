"""Offline scope policy checker. Does not read target contents or start jobs."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys


# Activities the scanner actually implements. Anything else is refused even if an
# engagement lists it, so a typo or a future activity can never run by accident.
IMPLEMENTED_ACTIVITIES = {"source_code_review"}
KNOWN_BACKENDS = {"darkbloom", "claude"}
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OWN_RELATIONSHIPS = {"own"}
EXTERNAL_RELATIONSHIPS = {"family", "friend", "client"}


def load_yaml(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError:
            import yaml  # Optional for YAML documents outside the JSON subset.
            fh.seek(0)
            data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return data


def _as_date(value, field: str, errors: list) -> dt.date | None:
    if isinstance(value, dt.date):
        return value.date() if isinstance(value, dt.datetime) else value
    try:
        return dt.date.fromisoformat(str(value))
    except (TypeError, ValueError):
        errors.append(f"{field}: missing or not an ISO date")
        return None


def _safe_rel_path(path: str) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path or ":" in path or path.startswith("/") or "\\" in path:
        return False
    parts = path.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def check(policy: dict, eng: dict, target_id: str, backend: str,
          activity: str = "source_code_review", today: dt.date | None = None) -> tuple[list, dict | None]:
    """Return (errors, target). An empty error list means the scan is allowed."""
    errors: list[str] = []
    today = today or dt.date.today()

    # Global switches
    if policy.get("scanning_enabled") is not True:
        errors.append("policy: scanning_enabled is not true (global kill switch)")
    enabled_phases = set(policy.get("enabled_phases") or [])

    # Identity
    eid = str(eng.get("engagement_id", ""))
    if not ID_RE.fullmatch(eid):
        errors.append("engagement_id: missing or invalid")

    # Status and approval
    if eng.get("status") != "approved":
        errors.append(f"status: '{eng.get('status')}' is not 'approved'")
    approval = eng.get("approval") or {}
    if not approval.get("approved_by"):
        errors.append("approval.approved_by: missing")
    approved_on = _as_date(approval.get("approved_on"), "approval.approved_on", errors)
    if approved_on and approved_on > today:
        errors.append("approval.approved_on: in the future")

    # Relationship and phase ordering
    client = eng.get("client") or {}
    relationship = client.get("relationship")
    phase = eng.get("phase")
    if relationship in OWN_RELATIONSHIPS:
        if phase not in (1, 2):
            errors.append("phase: own environments are phase 1 or 2")
    elif relationship in EXTERNAL_RELATIONSHIPS:
        if phase != 3:
            errors.append("phase: friends, family and clients are phase 3")
    else:
        errors.append("client.relationship: must be own, family, friend or client")
    if type(phase) is not int or phase not in enabled_phases:
        errors.append(f"phase: {phase} is not enabled in policy (enabled: {sorted(enabled_phases)})")

    # Signed ROE: mandatory for anything that is not the operator's own environment
    roe = eng.get("roe") or {}
    if relationship in EXTERNAL_RELATIONSHIPS or roe.get("required_signature"):
        if roe.get("required_signature") is not True:
            errors.append("roe.required_signature: must be true for external engagements")
        if not SHA256_RE.fullmatch(str(roe.get("sha256", ""))):
            errors.append("roe.sha256: signed ROE document hash missing or invalid")
        for side in ("signed_by_client", "signed_by_epicworks"):
            entry = roe.get(side) or {}
            if not entry.get("name"):
                errors.append(f"roe.{side}.name: missing")
            signed = _as_date(entry.get("date"), f"roe.{side}.date", errors)
            if signed and signed > today:
                errors.append(f"roe.{side}.date: in the future")

    # Time window
    window = eng.get("window") or {}
    start = _as_date(window.get("start"), "window.start", errors)
    end = _as_date(window.get("end"), "window.end", errors)
    if start and end:
        if not start <= today <= end:
            errors.append(f"window: today {today} is outside {start}..{end}")

    # Activity
    allowed_acts = set(eng.get("activities_allowed") or [])
    if activity not in allowed_acts:
        errors.append(f"activity: '{activity}' not in activities_allowed")
    if activity not in IMPLEMENTED_ACTIVITIES:
        errors.append(f"activity: '{activity}' is not implemented by EpicScan")

    # Backend (claude means source code leaves the building to Anthropic)
    if backend not in KNOWN_BACKENDS:
        errors.append(f"backend: unknown '{backend}'")
    if not isinstance(eng.get("backends_allowed"), list) or backend not in eng["backends_allowed"]:
        errors.append(f"backend: '{backend}' not in backends_allowed for this engagement")

    # Target allowlist
    target = None
    if not ID_RE.fullmatch(target_id or ""):
        errors.append("target: invalid id")
    else:
        matches = [t for t in (eng.get("targets") or []) if t.get("id") == target_id]
        if len(matches) != 1:
            errors.append(f"target: '{target_id}' is not on this engagement's allowlist")
        else:
            target = matches[0]
            if target.get("type") != "source_code":
                errors.append("target.type: only source_code is supported")
            src = target.get("source") or {}
            if src.get("kind") != "repo_path":
                errors.append("target.source.kind: only repo_path is supported")
            elif not _safe_rel_path(src.get("path", "")):
                errors.append("target.source.path: must be a plain relative path")
            if target.get("backends_allowed") is not None and (
                    not isinstance(target["backends_allowed"], list) or backend not in target["backends_allowed"]):
                errors.append(f"target: backend '{backend}' not allowed for this target")

    limits = eng.get("limits") or {}
    if type(limits.get("max_files")) is not int or limits["max_files"] < 1:
        errors.append("limits.max_files: required positive integer")

    return errors, target


def load_and_check(scope_dir: str, engagement_id: str, target_id: str, backend: str,
                   activity: str = "source_code_review") -> tuple[list, dict, dict | None]:
    if not ID_RE.fullmatch(engagement_id or ""):
        return ["engagement: invalid id"], {}, None
    policy = load_yaml(os.path.join(scope_dir, "policy.yaml"))
    path = os.path.join(scope_dir, "engagements", f"{engagement_id}.yaml")
    if not os.path.isfile(path):
        return [f"engagement: {engagement_id} not found in scope"], {}, None
    eng = load_yaml(path)
    if eng.get("engagement_id") != engagement_id:
        return ["engagement: file name and engagement_id differ"], eng, None
    errors, target = check(policy, eng, target_id, backend, activity)
    return errors, eng, target


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="EpicScan scope gate")
    ap.add_argument("--scope", required=True, help="scope directory (policy.yaml, engagements/)")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--backend", required=True)
    ap.add_argument("--activity", default="source_code_review")
    args = ap.parse_args(argv)
    try:
        errors, eng, target = load_and_check(args.scope, args.engagement, args.target,
                                             args.backend, args.activity)
    except Exception as exc:  # malformed YAML etc. -> refuse
        errors, eng, target = [f"invalid scope input ({type(exc).__name__})"], {}, None
    out = {"allowed": not errors, "errors": errors,
           "engagement": args.engagement, "target": args.target, "backend": args.backend,
           "source_path": None if errors else target["source"]["path"]}
    print(json.dumps(out))
    return 0 if not errors else 3


if __name__ == "__main__":
    sys.exit(main())
