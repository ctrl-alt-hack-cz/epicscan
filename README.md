# EpicScan

Offline tools for reviewing recorded decisions, checking authorization and comparing two synthetic test reports. Python 3.11 or newer. The example workflow needs no accounts, external services or third-party Python packages.

**Release boundary.** EpicScan consumes reports from an external producer such as [nano-analyzer](https://github.com/weareaisle/nano-analyzer). This repository does not bundle, download or invoke that scanner. The historical producer used a fork. Compatibility with every upstream revision has not been tested. You can run all examples without the producer.

## Try it

From a clean checkout, run:

```sh
bash scripts/check.sh
python3 -B examples/make_pair.py runs
python3 -B -m epicscan runs/before runs/after
python3 -B examples/recorded.py > runs/replies.json
python3 -B -m epicscan.validate runs/before runs/replies.json runs/reviewed
```

The example generator creates new directories, so use a fresh path for each run. The optional CLI gate check in the test script deliberately refuses the sample draft. The last command writes validation.json and validation.md under a new directory. Its two decisions are invented examples. Inspect the JSON or view the Markdown with a renderer that disables raw HTML and remote resources. Keep real inputs, logs and outputs out of version control.

## Offline validation

The replay command pairs recorded replies with existing finding IDs. Each reply has a JSON string in `text`, an optional `stop_reason` and optional usage counts. See [the example](examples/recorded.py) and [the schema](epicscan/validate.py). Missing, refused or malformed replies become uncertain. Unknown IDs and ambiguous duplicate IDs are rejected. No code is sent to a provider. Compare IDs against the same immutable input run, since IDs can change across runs.

Use `--candidates rejected` to replay the rejected queue into validation-rejected.json and validation-rejected.md. It includes only INVALID and UNCERTAIN triage rows. Excerpts use the producer's flattened filenames. Mismatching display names are rejected. Older files without display names can be ambiguous. Programmatic callers can supply price data to `replay` for cost accounting. Costs are unknown by default.

## Policy and integrity

```sh
python3 -B -m epicscan.gate --scope examples/scope --engagement demo --target sample --backend darkbloom
```

The example refuses with exit 3. An allowed record returns 0. The backend names are legacy record labels. Checking a record never contacts a provider. The example files are JSON, a subset of YAML. For other YAML documents use the optional dependency in requirements-yaml.txt. See the [authorization worksheet](roe/roe-template.md) and [workflow](roe/scoping-workflow.md). Policy checks cannot verify signatures, consent or ownership.

The integrity module checks trusted local files and directory trees. A result with any reported problems must be discarded. The optional provider helpers normalize messages or send a fixed connectivity test through a caller-supplied client. A live health check can incur a charge. Tests use a fake client.

## Offline container

The [Compose example](container/compose.yml) runs with a read-only root, no network and no host mounts. It needs PYTHON_BASE set to a verified local Python image with Python 3.11 or later. The build copies only the offline tools, schema, examples and tests. The loopback-only proxy files under container/egress are separate configuration examples and are not used by Compose.

## Synthetic comparison

Each completed smoke report should contain one copy-boundary finding and one format-string finding. Identical empty reports fail. The [toy C file](fixtures/smoke/smoke.c) contains deliberate errors. Treat it as test data only. It is never compiled or executed by this suite.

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

The comparison command exits with 0 for success, 1 for missed expectations and 2 for invalid evidence, argument or review errors.

## License

MIT for this distribution. See NOTICE for the separate Apache-2.0 upstream project.
