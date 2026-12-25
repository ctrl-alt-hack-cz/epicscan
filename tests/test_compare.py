import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from epicscan.compare import EXPECTED, classify, compare, fixture_labels, openai_reviewer
from epicscan.reports import _report_excerpt, _section, load_rejected
from examples.make_pair import example

OK = {"verdict": "pass", "reason": "both_complete"}
BOTH = list(EXPECTED)


class ComparisonTests(unittest.TestCase):
    def test_equal_failures_are_not_success(self):
        for labels in ([], BOTH[:1], BOTH * 2, BOTH + ["unclassified"]):
            result = compare(labels, labels, lambda _: OK)
            self.assertTrue(result["same"])
            self.assertFalse(result["passed"])

    def test_different_order(self):
        self.assertTrue(compare(BOTH, BOTH[::-1])["passed"])

    def test_both_versions_required(self):
        self.assertFalse(compare([], BOTH)["passed"])
        self.assertFalse(compare(BOTH, [])["passed"])

    def test_reviewer_disagreement(self):
        verdict = {"verdict": "uncertain", "reason": "ambiguous"}
        self.assertFalse(compare(BOTH, BOTH, lambda _: verdict)["passed"])

    def test_invalid_decision(self):
        for bad in [None, {}, dict(OK, extra=True), dict(OK, reason="extra")]:
            with self.assertRaises(ValueError):
                compare(BOTH, BOTH, lambda _: bad)

    def test_ambiguous_title(self):
        for title in ("other", "printf and strcpy"):
            self.assertEqual(classify(title), "unclassified")

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-only"})
    def test_openai_contract(self):
        def send(req, timeout):
            request = json.loads(req.data)
            self.assertFalse(request["store"])
            self.assertEqual(request["text"]["format"]["type"], "json_schema")
            self.assertEqual(set(json.loads(request["input"])["before"]), set(BOTH + ["unclassified"]))
            return io.BytesIO(json.dumps({"status": "completed", "output": [
                {"type": "message", "content": [{"type": "output_text", "text": json.dumps(OK)}]}
            ]}).encode())
        self.assertTrue(compare(BOTH, BOTH, openai_reviewer("example", transport=send))["passed"])

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-only"})
    def test_incomplete(self):
        def send(*args, **kwargs):
            return io.BytesIO(b'{"status":"incomplete","output":[]}')
        with self.assertRaises(ValueError):
            compare(BOTH, BOTH, openai_reviewer("example", transport=send))

    def test_reject_raw_text(self):
        with self.assertRaises(ValueError):
            compare(["raw text"], BOTH, lambda _: self.fail("unexpected call"))


class ReaderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "run"
        example(self.root, "test", ["Buffer overflow", "Format string"])

    def test_completed_run(self):
        self.assertEqual(fixture_labels(self.root), BOTH)

    def test_missing_file(self):
        next((self.root / "findings").iterdir()).unlink()
        with self.assertRaises(ValueError):
            fixture_labels(self.root)

    def test_failed_manifest(self):
        p = self.root / "epicscan-manifest.json"
        report = json.loads(p.read_text())
        for field, value in [("status", "running"), ("files_scanned", 0),
                             ("error_files", 1), ("target_id", "other")]:
            p.write_text(json.dumps(dict(report, **{field: value})))
            with self.assertRaises(ValueError):
                fixture_labels(self.root)

    def test_excerpt(self):
        p = self.root / "a_b.c.json"
        prefix = "A" * 41
        p.write_text(json.dumps({"display_name": "a/b.c", "report": prefix + "1\n" + prefix + "2"}))
        self.assertEqual(_report_excerpt(self.root, "a/b.c", prefix + "2"), prefix + "2")
        self.assertEqual(_report_excerpt(self.root, "a_b.c", prefix), "")
        self.assertEqual(_report_excerpt(self.root, "a/b.c", "  "), "")
        p.write_text("[]")
        self.assertEqual(_report_excerpt(self.root, "a/b.c", prefix), "")

    def test_fences(self):
        body = "~~~\n## B\n---\n~~~"
        self.assertEqual(_section("## A\n" + body + "\n## B", "A"), body)

    def test_rejected(self):
        row = dict(file="f", finding_title="T", verdict="INVALID", reasoning=42)
        (self.root / "triage.json").write_text(json.dumps([None, {}, dict(row, verdict="unknown"), row]))
        got = load_rejected(self.root)
        self.assertEqual([x["id"] for x in got], ["REJ-001"])
        self.assertEqual(got[0]["arbiter_reasoning"], "")


class ProviderTests(unittest.TestCase):
    def test_schema_matches(self):
        from epicscan.compare import SCHEMA
        self.assertEqual(json.loads((Path(__file__).parents[1] / "review.schema.json").read_text()), SCHEMA)

    @patch("epicscan.compare.subprocess.run")
    def test_codex_contract(self, run):
        from epicscan.compare import codex_reviewer

        def respond(cmd, **kwargs):
            self.assertIn("--ephemeral", cmd)
            self.assertIn("read-only", cmd)
            self.assertIn("--no-subagents", cmd)
            self.assertNotIn("smoke.c", cmd[-1])
            Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(OK))

        run.side_effect = respond
        self.assertTrue(compare(BOTH, BOTH, codex_reviewer)["passed"])
        run.assert_called_once()

    @patch("epicscan.compare.subprocess.run")
    def test_no_free_text_to_codex(self, run):
        from epicscan.compare import codex_reviewer
        with self.assertRaises(ValueError):
            codex_reviewer({"before": {"file": "arbitrary text"}, "after": {}})
        run.assert_not_called()
