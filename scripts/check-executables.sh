#!/bin/sh
# Cross-OS edits can drop the executable bit on hooks and check scripts.
set -eu

files='.githooks/pre-commit .githooks/pre-push scripts/check.sh scripts/check-fast.sh scripts/check-process-signals.sh scripts/check-ignored-tests.sh scripts/check-executables.sh scripts/check-secrets.sh scripts/check-identity.sh'
failed=0

for file in $files; do
    if [ ! -x "$file" ]; then
        echo "not executable: $file (restore the bit from WSL)" >&2
        failed=1
    fi
done

exit "$failed"
