"""Offline validator and report-reader regressions."""
import json
import tempfile
import unittest
from pathlib import Path

from epicscan import reports, validate

VULN = """# VULN-001: Alpha

- **File**: `ordinary.c`

## Scanner finding

Example text

---

## Triage reasoning
Example
"""
GOOD = json.dumps(dict(verdict="false_positive", confidence=90, severity="none", cwe="",
                       attacker_input="", reasoning="Example decision",
                       external_facts=["Example"], related_issue=""))


def make_run(tmp):
    run, tgt = Path(tmp) / "run", Path(tmp) / "target"
    (run / "findings").mkdir(parents=True)
    tgt.mkdir()
    (run / "findings" / "VULN-001_first.md").write_text(VULN, encoding="utf-8")
    (run / "triage.json").write_text(json.dumps([
        dict(verdict="VALID", file="ordinary.c", finding_title="Alpha", reasoning="example"),
        dict(verdict="INVALID", file="ordinary.c", finding_title="other", reasoning="no"),
    ]), encoding="utf-8")
    (tgt / "ordinary.c").write_text("one\ntwo\n", encoding="utf-8")
    return run, tgt


def run_with(reply, stop="end_turn"):
    with tempfile.TemporaryDirectory() as tmp:
        run, _ = make_run(tmp)
        item = {"text": reply, "stop_reason": stop, "usage": {"input_tokens": 2}}
        rep = validate.replay(run, {"VULN-001": item})
        out = Path(tmp) / "output"
        validate.write_report(out, rep)
        return (rep, (out / "validation.md").read_text(),
                json.loads((out / "validation.json").read_text()), item)


class ValidatorTests(unittest.TestCase):
    def test_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, tgt = make_run(tmp)
            rows = validate.load_survivors(run)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["id"], "VULN-001")
            self.assertEqual(rows[0]["scanner_finding"], "Example text")
            self.assertEqual(rows[0]["arbiter_reasoning"], "example")
            self.assertEqual(validate._find_source(tgt, "ordinary.c"), str(tgt / "ordinary.c"))
            self.assertIsNone(validate._find_source(tgt, "../run/triage.json"))
            self.assertEqual(validate._numbered("x\ny").splitlines()[1].strip(), "2  y")

    def test_rejected_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = make_run(tmp)
            (run / "ordinary.c.json").write_text(json.dumps({"report": "intro other item"}))
            report = validate.replay(run, {"REJ-001": {"text": GOOD}}, candidates="rejected")
            self.assertEqual(report["findings"][0]["scanner_finding"], "other item")
            self.assertEqual(report["findings"][0]["local_verdict"], "INVALID")
            validate.write_report(run / "out", report)
            self.assertTrue((run / "out" / "validation-rejected.json").exists())
            self.assertFalse((run / "out" / "validation.json").exists())
            with self.assertRaises(FileExistsError):
                validate.write_report(run / "out", report)

    def test_usage(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = make_run(tmp)
            prices = dict(input_tokens=5, output_tokens=25, cache_read_input_tokens=0.5,
                          cache_creation_input_tokens=6.25)
            item = dict(text=GOOD, usage=dict(input_tokens=100, output_tokens=50,
                                               cache_creation_input_tokens=2000))
            report = validate.replay(run, {"VULN-001": item}, prices=prices)
            self.assertEqual(report["cost_usd_estimate"], round((100*5 + 50*25 + 2000*6.25)/1e6, 4))
            self.assertEqual(report["counts"]["false_positive"], 1)
            self.assertIn("false_positive (90%)", validate.markdown(report))
            self.assertEqual(validate.replay(run, {})["usage"]["errors"], 1)
            with self.assertRaises(ValueError):
                validate.replay(run, {"unknown": item})

    def test_bad_reply(self):
        self.assertEqual(run_with("", "refusal")[0]["usage"]["refusals"], 1)
        self.assertEqual(run_with("not json")[0]["counts"]["uncertain"], 1)

    def test_regressions(self):
        def check(name, passed):
            with self.subTest(case=name):
                self.assertTrue(passed)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def write_json(name, data):
                (root / name).write_text(json.dumps(data), encoding="utf-8")

            def excerpt(title="Beta", name="ordinary.c"):
                return reports._report_excerpt(tmp, name, title)

            write_json("ordinary.c.json", {"report": "Intro Beta text"})
            check("flat report", excerpt() == "Beta text")
            check("missing title", excerpt("Absent") == "")
            check("missing report", excerpt(name="missing.c") == "")
            check("blank title", excerpt("") == excerpt(" \t ") == "")
            (root / "ordinary.c.json").write_text("{", encoding="utf-8")
            check("invalid report JSON", excerpt() == "")
            for name in ("a/b.c", "a\\b.c", "a/b/c.c"):
                write_json(name.replace("/", "_").replace("\\", "_") + ".json", {"report": "Intro Beta text"})
                check(f"producer filename {name}", excerpt(name=name) == "Beta text")

            prefix = "item" * 12
            write_json("ordinary.c.json", {"report": prefix + " old\n" + prefix + " new"})
            check("prefer full title", excerpt(prefix + " new") == prefix + " new")
            check("truncated title fallback", excerpt(prefix + " other").startswith(prefix + " old"))
            write_json("ordinary.c.json", {"report": "Beta" + "a" * 3000})
            check("excerpt cap", len(excerpt()) == 2500)
            for i, data in enumerate([[], None, "Beta", 1, {"report": 42}, {"report": ["Beta"]}, {"report": {}}, {}]):
                write_json("ordinary.c.json", data)
                check(f"unexpected report shape {i}", excerpt() == "")

            check("no triage or findings", validate.load_rejected(tmp) == validate.load_survivors(tmp) == [])
            row = {"file": "ordinary.c", "finding_title": "Alpha", "verdict": "VALID", "reasoning": "yes"}
            write_json("triage.json", [dict(row, verdict=k) for k in
                                      ("VALID", "PENDING", "INVALID", "bad", "UNCERTAIN", None, "INVALID")] + [{}])
            rejected = validate.load_rejected(tmp)
            check("only rejected verdicts in order", [r["local_verdict"] for r in rejected] ==
                  ["INVALID", "UNCERTAIN", "INVALID"])
            check("number accepted rows only", [r["id"] for r in rejected] == ["REJ-001", "REJ-002", "REJ-003"])
            check("uncertain row fallback", rejected[1] == {
                "id": "REJ-002", "file": "ordinary.c", "title": "Alpha", "local_verdict": "UNCERTAIN",
                "scanner_finding": "Alpha", "arbiter_reasoning": "yes",
            })
            for i, data in enumerate([[None, 3, "x"], {"foo": 1}, None]):
                write_json("triage.json", data)
                check(f"skip malformed queue {i}", validate.load_rejected(tmp) == [])

            (root / "findings").mkdir()
            (root / "findings" / "VULN-001_f.md").write_text(
                "# VULN-001: Alpha\n- **File**: `ordinary.c`\n## Scanner finding\nBody", encoding="utf-8")
            for i, (data, expected) in enumerate([
                ([None, "x", row], "yes"), ([dict(row, file=[]), row], "yes"),
                ([dict(row, reasoning=1)], ""), ({"x": 1}, ""), (None, ""),
                ([dict(row, verdict="INVALID")], ""), ([dict(row, reasoning="x" * 4200)], "x" * 4000),
            ]):
                write_json("triage.json", data)
                found = validate.load_survivors(tmp)
                check(f"survivor metadata {i}", len(found) == 1 and found[0]["arbiter_reasoning"] == expected
                      and found[0]["scanner_finding"] == "Body")

            write_json("a_b.c.json", {"display_name": "a_b.c", "report": "Beta from a different file"})
            check("colliding report filenames", excerpt(name="a/b.c") == "")
            check("matching report filename", excerpt(name="a_b.c") == "Beta from a different file")
            rejected_row = dict(row, verdict="INVALID")
            write_json("triage.json", [dict(rejected_row, file=42), dict(rejected_row, finding_title=[]),
                                       dict(rejected_row, finding_title="  "), dict(rejected_row, file=""),
                                       dict(rejected_row, reasoning={"bad": True})])
            rejected = validate.load_rejected(tmp)
            check("skip unusable rows without losing later candidates", len(rejected) == 1
                  and rejected[0]["id"] == "REJ-001" and rejected[0]["arbiter_reasoning"] == "")

        for marker in ("```", "~~~"):
            body = f"start\n{marker}md\n## Example\n---\n{marker}\nlast"
            for i, tail in enumerate(("\n---\nnext", "\n## End\nnext", "")):
                check(f"fenced example {marker} {i}", reports._section("## A+B\n\n" + body + tail, "A+B") == body)
            check(f"ignore fenced heading {marker}",
                  reports._section(f"{marker}\n## A\nexample\n{marker}\n## A\nreal", "A") == "real")
        check("empty before heading", reports._section("## A\n\n## B\ntext", "A") == "")
        check("empty before separator", reports._section("## A\n\n---\ntext", "A") == "")
        check("absent section", reports._section("## X\ntext", "A") == "")
        check("ordinary separator", reports._section("Intro\n## A\n\nOne\nTwo\n---\nnext", "A") == "One\nTwo")
        check("ordinary next heading", reports._section("## A\n\nHi\n## Next\nBye", "A") == "Hi")

        good = json.loads(GOOD)
        for i, obj in enumerate([
            [], None, {}, dict(good, verdict="invalid-private-value"), dict(good, severity="unknown"),
            dict(good, confidence=True), dict(good, confidence=101), dict(good, confidence=-1),
            dict(good, external_facts=[3]), dict(good, reasoning=3), dict(good, id="bad"),
            dict(good, confidence=2.3), dict(good, external_facts="text"),
        ]):
            rep, md, saved, _ = run_with(json.dumps(obj))
            check(f"invalid structured reply {i}", saved == rep and saved["counts"]["uncertain"] == 1
                  and saved["usage"]["errors"] == saved["usage"]["calls"] == 1
                  and saved["findings"][0].get("error") and saved["findings"][0]["id"] == "VULN-001"
                  and "invalid-private-value" not in md)
        for confidence in (0, 100):
            rep, _, _, _ = run_with(json.dumps(dict(good, confidence=confidence)))
            check(f"confidence boundary {confidence}", rep["counts"]["false_positive"] == 1)

        with tempfile.TemporaryDirectory() as tmp:
            run, tgt = make_run(tmp)
            (Path(run) / "findings" / "VULN-002_second.md").write_text(
                VULN.replace("VULN-001", "VULN-002"), encoding="utf-8")

            result = validate.replay(run, {
                "VULN-001": {"text": "{}", "usage": {"input_tokens": 100}},
                "VULN-002": {"text": GOOD, "usage": {"input_tokens": 100}},
            })
            check("continue after malformed reply",
                  [f["verdict"] for f in result["findings"]] == ["uncertain", "false_positive"]
                  and result["usage"]["errors"] == 1 and result["usage"]["calls"] == 2
                  and result["usage"]["input_tokens"] == 200)
