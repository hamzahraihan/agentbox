#!/bin/sh
set -eu

cargo fmt --all -- --check
./scripts/check-process-signals.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
