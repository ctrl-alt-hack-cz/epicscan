"""Authorization checks using invented records only."""
import copy
import datetime as dt
import unittest
from pathlib import Path
from epicscan import gate

TODAY = dt.date(2026, 11, 21)
POLICY = {"scanning_enabled": True, "enabled_phases": [1]}
BASE = {
    "engagement_id": "demo", "phase": 1, "status": "approved",
    "client": {"relationship": "own"},
    "approval": {"approved_by": "Example reviewer", "approved_on": "2026-11-20"},
    "window": {"start": "2026-11-20", "end": "2026-12-31"},
    "activities_allowed": ["source_code_review"], "backends_allowed": ["darkbloom"],
    "limits": {"max_files": 5},
    "targets": [{"id": "t1", "type": "source_code", "source": {"kind": "repo_path", "path": "a/b"}}],
}

def errs(eng=None, policy=None, target="t1", backend="darkbloom", activity="source_code_review"):
    return gate.check(policy or POLICY, eng or BASE, target, backend, activity, TODAY)[0]

def mod(**kw):
    e = copy.deepcopy(BASE)
    for k, v in kw.items():
        e[k] = v
    return e

cases = {
    "baseline allowed": (errs(), True),
    "kill switch": (errs(policy={"scanning_enabled": False, "enabled_phases": [1]}), False),
    "draft refused": (errs(mod(status="draft")), False),
    "unknown target": (errs(target="t2"), False),
    "backend not allowed": (errs(backend="claude"), False),
    "network scan refused": (errs(mod(activities_allowed=["network_scan"]), activity="network_scan"), False),
    "expired window": (errs(mod(window={"start": "2026-01-01", "end": "2026-11-01"})), False),
    "phase 2 not enabled": (errs(mod(phase=2)), False),
    "path traversal": (errs(mod(targets=[{"id": "t1", "type": "source_code", "source": {"kind": "repo_path", "path": "../x"}}])), False),
    "absolute path": (errs(mod(targets=[{"id": "t1", "type": "source_code", "source": {"kind": "repo_path", "path": "/etc"}}])), False),
    "client without ROE": (errs(mod(phase=3, client={"relationship": "client"}), policy={"scanning_enabled": True, "enabled_phases": [1, 2, 3]}), False),
    "own env as phase 3": (errs(mod(phase=3), policy={"scanning_enabled": True, "enabled_phases": [3]}), False),
}
signed = mod(phase=3, client={"relationship": "client"},
             roe={"required_signature": True, "sha256": "a" * 64,
                  "signed_by_client": {"name": "C", "date": "2026-11-20"},
                  "signed_by_epicworks": {"name": "Example reviewer", "date": "2026-11-20"}})
cases["client with signed ROE, phase 3 enabled"] = (errs(signed, policy={"scanning_enabled": True, "enabled_phases": [1, 2, 3]}), True)
cases["client with signed ROE, phase 3 disabled"] = (errs(signed), False)


class GateTests(unittest.TestCase):
    def test_examples(self):
        for name, (errors, allowed) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(not errors, allowed, errors)

    def test_bad_path(self):
        for path in [None, 42, "a/../b", "/x", "C:/x", "a//b", "a\\b", ""]:
            with self.subTest(path=path):
                self.assertFalse(gate._safe_rel_path(path))

    def test_wrong_types(self):
        for scope in [mod(limits={"max_files": True}), mod(phase=True), mod(backends_allowed="darkbloom")]:
            self.assertTrue(errs(scope))

    def test_default_deny(self):
        scope = Path(__file__).parents[1] / "examples" / "scope"
        errors, _, _ = gate.load_and_check(scope, "demo", "sample", "darkbloom")
        self.assertTrue(any("global kill switch" in x for x in errors))
        self.assertTrue(any("approved" in x for x in errors))
