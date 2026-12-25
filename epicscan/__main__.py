"""Offline by default. Exit 0 on pass, 1 on failed expectations, 2 on invalid evidence."""
import argparse
import json
import sys
import subprocess
from pathlib import Path
from .compare import codex_reviewer, compare, fixture_labels, openai_reviewer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--review", type=Path, help="provider-neutral decision JSON")
    group.add_argument("--codex", action="store_true", help="request an OpenAI Codex review of aggregate counts")
    group.add_argument("--openai-model", help="explicitly send aggregate counts to OpenAI")
    args = parser.parse_args()
    try:
        reviewer = None
        if args.review:
            def reviewer(_counts):
                return json.loads(args.review.read_text(encoding="utf-8"))
        elif args.codex:
            reviewer = codex_reviewer
        elif args.openai_model is not None:
            reviewer = openai_reviewer(args.openai_model)
        report = compare(fixture_labels(args.before), fixture_labels(args.after), reviewer)
    except (subprocess.SubprocessError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(f"Unable to validate evidence or provider response ({type(exc).__name__})", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
