#!/bin/sh
# Fail when a revision range would carry a real credential into the remote.
# The hostile tests plant synthetic markers; those are deliberately not matched.
set -eu

empty_tree=4b825dc642cb6eb9a060e54bf8d69288fbee4904
base=${1:-}
head=${2:-HEAD}

if [ -z "$base" ]; then
    if git rev-parse --verify -q origin/main >/dev/null 2>&1; then
        base=origin/main
    else
        base=$empty_tree
    fi
fi

# Real credential shapes only. Generic words such as "secret" appear all over
# the hostile suite and would make this check useless.
patterns='ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-[A-Za-z0-9]{20,}|sk-proj-|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|xox[baprs]-|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.'

# Files that are credential stores by convention.
names_pattern='(^|/)\.env(\.|$)|(\.pem$|\.key$)|(^|/)id_rsa($|\.)|(^|/)\.npmrc$|(^|/)\.pypirc$|(^|/)credentials($|\.)'

# Exclude this checker from its own scan: the `patterns=` line below contains
# the literal token prefixes it searches for, so a full-history range (for
# example the first tag push) would report it as a credential.
diff=$(git diff "$base" "$head" -- ':(exclude,top)scripts/check-secrets.sh')
added=$(git diff --name-only --diff-filter=A "$base" "$head" --)

# Purpose-built honeypot canaries are fake by construction: a PRIVATE KEY
# header line carrying the unique canary marker is not a credential.
hits=$(printf '%s\n' "$diff" | grep -E "^\\+[^+].*($patterns)" | grep -vE 'BEGIN [A-Z ]*PRIVATE KEY.*agentbox-canary-fake-do-not-use|agentbox-canary-fake-do-not-use.*BEGIN [A-Z ]*PRIVATE KEY' || true)
bad_names=$(printf '%s\n' "$added" | grep -Ei "$names_pattern" || true)

if [ -n "$hits" ] || [ -n "$bad_names" ]; then
    echo 'secret audit failed: credentials in the pushed range' >&2
    [ -z "$hits" ] || printf 'credential value:\n%s\n' "$hits" >&2
    [ -z "$bad_names" ] || printf 'credential file added:\n%s\n' "$bad_names" >&2
    exit 1
fi

echo "secret audit clean: $base..$head"
