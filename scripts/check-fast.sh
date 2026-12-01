#!/bin/sh
set -eu

cargo fmt --all -- --check
./scripts/check-process-signals.sh
./scripts/check-ignored-tests.sh
./scripts/check-executables.sh
./scripts/check-identity.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
