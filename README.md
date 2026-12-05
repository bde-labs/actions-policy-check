# actions-policy-check

Predict which GitHub Actions references a saved allow, block, and pin policy would block.

[![Checks](https://github.com/bde-labs/actions-policy-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/actions-policy-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own scenario file
uvx --from git+https://github.com/bde-labs/actions-policy-check actions-policy-check path/to/scenario.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/actions-policy-check
actions-policy-check path/to/scenario.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/actions-policy-check.git && cd actions-policy-check
python3 -B -m actions_policy_check samples/all_allowed.json
```

The bundled sample exits 0:

```
policy: sha_pinning_required=true require_lockfile=true allow=2 block=1
workflow: .github/workflows/ok.yml onboarded=true
  step acme-labs/checkout@v6: allowed
  step orbit-co/build@v2: allowed
references: 2, allowed: 2, blocked: 0
note: models documented behaviour only; GitHub's server decides; allowed does not mean an action is safe; not a vulnerability scanner.
```

The command is `python3 -B -m actions_policy_check.cli SCENARIO.json|-`. One JSON file, or `-` for standard input.

This predicts which GitHub Actions `uses:` references the allow list, block list, "require full-length commit SHA" and "require lockfile" policies would block. It models documented behaviour only; GitHub's server decides. A predicted "allowed" does not mean an action is safe, and this is not a vulnerability scanner. It reads one JSON file, never talks to GitHub and never reads workflow files. All owners, repositories and SHAs in `samples/` are invented.

The rules are written from the GitHub Docs pages on controlling workflow execution, workflow dependency lockfiles and the enterprise Actions policy, and the Aug 15, 2025 changelog on blocking and SHA pinning. No text or code is copied from them or from any linter.

## Use

    python3 -B -m actions_policy_check.cli SCENARIO.json|-
    bash check

The scenario is JSON of at most 1,000,000 bytes: `policy` with `sha_pinning_required`, `require_lockfile` (true or false), `allow` and `block` (lists of patterns; block patterns are written without a leading `!`), and `workflows`, a list of objects with `path`, `onboarded` (true or false) and `uses`. Each `uses` entry has `ref`, `level` (`step` or `job`), an optional `locked_commit` (40 hex characters) and an optional `callee_onboarded` (true or false; required for a job reference when `require_lockfile` is on).

## Rules

- A reference is pinned when the part after `@` is exactly 40 hex characters.
- `sha-pinning` blocks a step reference when the policy is on, its workflow is not onboarded and it is not pinned. `require-lockfile` blocks a step reference when the policy is on and its workflow is not onboarded. A job reference is judged by `callee_onboarded` (blocked when false), never by the caller's lockfile, and is never blocked by SHA pinning.
- `allow` applies only when it is not empty: a reference matching no allow pattern is `not-in-allow-list`. A reference matching a block pattern is `block-list`, and a block entry overrides any allow entry. All reasons that apply are printed, in this order: sha-pinning, require-lockfile, not-in-allow-list, block-list.
- Patterns: a bare `*`, `OWNER/*`, `OWNER/REPOSITORY@*`, `OWNER/REPOSITORY@TAG-OR-SHA` and `OWNER/REPOSITORY/PATH/FILENAME@TAG-OR-SHA`. Other forms, including partial wildcards, local `./` and `docker://` references, exit 2 with the entry named. Matching is exact and case-sensitive.
- When a workflow is onboarded and a step reference has `locked_commit`, the allow and block lists are matched against the locked commit, not the written tag. A tag entry such as `actions/checkout@v6` then does not match (`not-in-allow-list` with a note); `actions/checkout@*`, `actions/*` and the full SHA do. A block entry written as a tag does not match either, and a warning names it.

## Output and exit codes

A `policy:` line, then per workflow a `workflow:` line and one line per reference (`allowed` or `blocked:` with reasons), warning lines, `references: T, allowed: A, blocked: B` and a fixed note line. Exit 1 if any reference is blocked, 0 if none, 2 for bad input (one stderr line per problem, `error: FILE: FIELD: reason`, nothing on stdout). Warnings never change the exit code.

## Open facts and out of scope

Open: pattern matching beyond the documented examples (partial wildcards, case sensitivity, `local_only`, local actions, `docker://`) was not checked, so unlisted forms exit 2; the Docs state the three lockfile cases with both policies on, and with only SHA pinning on an onboarded workflow is treated like case (a); job-level reusable workflows may be referenced by tag under SHA pinning, as the enterprise policy page says; plan availability of each policy was not checked. Out of scope: parsing YAML or `actions.lock`, generating or verifying a lockfile, checking that a commit exists, Dependabot, immutable releases.

## Contributing

Bug reports and sanitized scenario fixtures are welcome. Open an [issue](https://github.com/bde-labs/actions-policy-check/issues) or start a [discussion](https://github.com/bde-labs/actions-policy-check/discussions). Run `bash check` from the repository root to verify all tests offline.
