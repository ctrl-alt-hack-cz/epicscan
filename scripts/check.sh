#!/usr/bin/env bash
# Offline release checks. No target, provider or credentials required.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -B -m unittest -q
status=0
python3 -B -m epicscan.gate --scope examples/scope --engagement demo --target sample --backend darkbloom || status=$?
[[ $status == 3 ]] || { echo "expected refusal of demo engagement" >&2; exit 1; }
