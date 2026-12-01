#!/bin/sh
# An ignored test is a test that does not run; the hostile suite must stay live.
set -eu

matches=$(grep -RnE '^[[:space:]]*#\[ignore\]' crates --include='*.rs' || true)
if [ -n "$matches" ]; then
    echo 'tests must not be #[ignore]d to get a green build:' >&2
    echo "$matches" >&2
    exit 1
fi
