# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues. Use the `gh` CLI for all operations.

## Conventions

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`, or `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`: `gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>` (database id, as in **Blocking** below). Without sub-issues, put `Part of #<parent>` at the top of the child body.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with `gh issue create --blocked-by <n>,<n> ...` or `gh issue edit <child> --add-blocked-by <blocker>` (`gh` 2.94+). Older `gh`: `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`, where `<blocker-db-id>` is the blocker's numeric **database id** (`gh api repos/<owner>/<repo>/issues/<n> --jq .id`, _not_ the `#number` or `node_id`). Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Count open blockers**: `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by` (open blockers only; 0 means startable). `gh issue view <n> --json blockedBy` also lists closed blockers, so filter it: `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.
- **Comment on an issue**: `gh issue comment <number> --body "..."`
- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Close**: post the explanation with `gh issue comment <number> --body "..."`, then `gh issue close <number>`. On an already-closed issue, `gh issue close --comment` drops the comment and still exits 0.
- **Comment bodies**: pass `--body-file <file>`, never an inline double-quoted `--body` — backticks and `$(...)` in prose get shell-substituted and silently mangled. **Edit a PR body** with `gh api -X PATCH repos/{owner}/{repo}/pulls/<number> --input <json-file>`; `gh pr edit` can fail with a Projects-classic GraphQL error.
- **Branch recovery**: after force-moving a branch pointer (`git branch -f`) and pushing, verify the remote tip (`gh api repos/<owner>/<repo>/branches/<branch> --jq .commit.sha`) before `gh pr create` — a stale remote fails creation with "No commits between". Merge without switching the local checkout via `gh api -X PUT repos/<owner>/<repo>/pulls/<number>/merge`.
- **Merge commits, not squash**: land PRs with merge commits so intermediate commits (review fixes, hostile-test red/green commits) stay in main's history; a squash silently drops them (PR #45 squashed vs #42 merge commit, retro #5). If a squash is ever used intentionally, say so in the PR body.

Infer the repo from `git remote -v`; `gh` does this automatically when run inside a clone.

File issues only into the user's own repo. Never file into `mattpocock/skills` (the repo these skills come from) unless the user owns it. In a fork, `gh` can default to the upstream parent, so before the first `gh issue create` of a session, check the target with `gh repo view --json nameWithOwner` and confirm it with the user if it is not their repo.

## CI runs

- **Watch a run to completion**: `gh run watch <run-id> --exit-status` blocks and returns the conclusive status in one call. Use it instead of repeated `gh run list` polls. Redirect its stdout (`>/dev/null 2>&1; echo $?`) — the refresh display otherwise dumps thousands of lines into context — then confirm the conclusion with `gh api repos/<owner>/<repo>/actions/runs/<run-id> --jq .conclusion`.
- **On resume, check status first**: `gh api repos/<owner>/<repo>/actions/runs/<run-id> --jq '"\(.status)/\(.conclusion)"'` is instant. Only watch when the run is still in progress (retro #6: after an interrupted watch, the API check answered immediately).

## Releases

- **Check the version is free first**: `git ls-remote --tags origin 'v*'` and `gh release list`. If the target tag or release already exists, another session may already be cutting it — stop and look before bumping (retro #4: two sessions cut v0.4.0 in parallel).
- **Version spots**: `crates/agentbox-cli/Cargo.toml` and `crates/agentbox-core/Cargo.toml` (no workspace-shared version); `Cargo.lock` updates on the first build. Append the release-notes chain entry in `README.md`.
- **Verify the push landed before tagging**: after pushing, confirm `git ls-remote origin main` equals your HEAD. A push that silently failed otherwise surfaces later as a 422 at `gh release create`.
- **Tag and release**: `git tag vX.Y.Z`, push the tag, then `gh release create vX.Y.Z --title "agentbox vX.Y.Z" --notes-file <file>` (notes via file, as with comment bodies). Watch CI on the release commit.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh pr` equivalents:

- **Read a PR**: `gh pr view <number>`, then `gh pr view <number> --comments` (off a TTY, `--comments` prints only the comments, not the body), and `gh pr diff <number>` for the diff.
- **List external PRs for triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comment / label / close**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be either: resolve with `gh pr view 42` and fall back to `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Create a GitHub issue.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single issue with **child** issues as tickets.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: see **Blocking** under Conventions.
- **Frontier query**: list the map's open children (`gh issue list --state open`, scoped to the map's sub-issues / task list), drop any with an open blocker (see **Count open blockers**, or an open issue in the `Blocked by` line) or an assignee; first in map order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then append a context pointer (gist + link) to the map's Decisions-so-far.
