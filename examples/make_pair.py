"""Generate two fictional smoke-run folders. No scanner or network needed."""
import json
import sys
from pathlib import Path


def example(root, version, titles):
    root.mkdir()
    folder = root / "findings"
    folder.mkdir()
    manifest = {"status": "completed", "target_id": "smoke-fixture",
                "files_scanned": 1, "error_files": 0, "epicscan_version": version}
    (root / "epicscan-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    triage = []
    for index, title in enumerate(titles, 1):
        name = f"VULN-{index:03d}"
        (folder / f"{name}_smoke.c.md").write_text(
            f"# {name}: {title}\n- **File**: `smoke.c`\n## Scanner finding\nExample\n",
            encoding="utf-8")
        triage.append({"file": "smoke.c", "verdict": "VALID", "finding_title": title})
    (root / "triage.json").write_text(json.dumps(triage), encoding="utf-8")


if __name__ == "__main__":
    parent = Path(sys.argv[1])
    parent.mkdir(parents=True, exist_ok=True)
    for folder in ("before", "after"):
        example(parent / folder, folder, ["Buffer overflow", "Format string"])
