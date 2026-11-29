#!/bin/sh
set -eu

# Every process signal in the CLI must go through src/process_tree.rs, where
# the recorded PID identity is verified before signalling.
matches=$(grep -Rn 'libc::kill' crates/agentbox-cli/src --include='*.rs' \
    | grep -v 'crates/agentbox-cli/src/process_tree.rs' || true)
if [ -n "$matches" ]; then
    echo "route process signals through crates/agentbox-cli/src/process_tree.rs:" >&2
    echo "$matches" >&2
    exit 1
fi
