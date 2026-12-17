#!/bin/sh
set -eu

# --quiet keeps an agent's context clean: output goes to a log, and only a
# failure (with the full log) or the final "check: ok" line is printed.
quiet=0
if [ "${1:-}" = "--quiet" ]; then
  quiet=1
  log=$(mktemp)
  trap 'rm -f "$log"' EXIT
fi

run() {
  if [ "$quiet" = 1 ]; then
    if ! "$@" >>"$log" 2>&1; then
      cat "$log"
      exit 1
    fi
  else
    "$@"
  fi
}

run cargo fmt --all -- --check
run ./scripts/check-process-signals.sh
run ./scripts/check-ignored-tests.sh
run ./scripts/check-executables.sh
run ./scripts/check-identity.sh
run cargo clippy --workspace --all-targets -- -D warnings
run cargo test --workspace

if [ "$quiet" = 1 ]; then
  echo "check: ok"
fi
