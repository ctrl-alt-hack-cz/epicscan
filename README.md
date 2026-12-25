# EpicScan

Compare two runs of a small, synthetic regression fixture. Each completed report should have exactly one copy-boundary finding and one format-string finding. Two identical empty reports fail. The checks run locally by default.

This release contains the report readers, comparison logic, example generator, review interface and tests. It does not include a scanner, private deployment files or any real reports.

## Try it

Use Python 3.11 or newer. No packages to install.

```sh
python3 -B -m unittest -q
python3 -B examples/make_pair.py runs
python3 -B -m epicscan runs/before runs/after
```

The example generator creates new directories. Use a fresh parent path for a second example. For a negative test, remove a finding from a disposable example. The reader should reject the inconsistent evidence.

## What is compared

The CLI accepts trusted local directories for the single-file smoke fixture. Each needs a completed epicscan-manifest.json, triage.json, and a findings directory containing the surviving Markdown reports. Look at examples/make_pair.py for the minimal format. The reader checks the file count, error count, fixture name and agreement between surviving reports and triage. Independently confirm both runs used the same fixture and settings. The reader does not authenticate manifests.

Classification uses title keywords. Unknown or mixed titles require review. The program compares counts with the expected pair even when both versions agree. It cannot certify code safety or absence of regressions elsewhere.

## Optional second opinion

Any provider can review the two count maps. Supply the decision using review.schema.json and run:

```sh
python3 -B -m epicscan runs/before runs/after --review review.json
```

A passing decision requires exactly one of each expected label and no unclassified items in **both** maps. Use a fresh decision for each comparison. Offline review files are operator supplied and are not authenticated. Python callers may instead pass a callable as the third argument to compare(before, after, reviewer). Only a passing decision and a passing deterministic comparison yield success.

If your installed Codex CLI is already signed in, you can have OpenAI review counts without configuring a separate API key:

```sh
python3 -B -m epicscan runs/before runs/after --codex
```

This optional command uses an ephemeral read-only session in a fresh temporary directory. It supplies counts and a fixed decision schema, never the run directories. The CLI uses your account, local configuration and allowance. It is an independent check of the counts, not a second analysis of the source or of individual findings.

For direct OpenAI validation, set OPENAI_API_KEY through your secret manager. Select a Responses API model supporting strict structured outputs.

```sh
python3 -B -m epicscan runs/before runs/after --openai-model "$OPENAI_MODEL"
```

The direct adapter sends fixed instructions, the model selection, a decision schema and six integer counts. It does not send source code, paths, titles, reports or credentials in the prompt. Normal API charges may apply. The adapter requests store=false. Check your provider's retention terms. Tests use an in-memory transport.

Exit status 0 means the checks passed, 1 means expectations were missed, and 2 means invalid evidence, arguments or review errors.

## License

MIT for this distribution. See NOTICE for the separate Apache-2.0 upstream project.
