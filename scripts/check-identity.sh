#!/bin/sh
# A local [user] block outranks the global identity, so a stray
# `git config user.name t` silently authors every later commit under a
# placeholder that GitHub cannot attribute. This repo inherits its identity
# from global config only; see AGENTS.md section 6.
set -eu

failed=0

for key in user.name user.email; do
    value=$(git config --local --get "$key" 2>/dev/null || true)
    if [ -n "$value" ]; then
        echo "local $key=$value overrides the global identity" >&2
        echo "  git config --local --unset $key" >&2
        failed=1
    fi
done

if [ "$failed" -ne 0 ]; then
    echo "commits would be authored under the local identity, not your global one" >&2
    exit 1
fi
