# 0010: The plan on a branch never merged; design and code on `main`

Date: 2026-12-15. Status: the split decided by the research owner; where
`results/` and `CLAUDE.md` go, and the pull request's new target, proposed
here for the owner to confirm.

## Context

`decisions/0002`, item 5, put the plan, the specification and the decisions
on the branch `plan`, to reach `main` by pull request. The Phase 1 pull
request was opened from `phase-1` into `plan`.

The owner then asked to move the plan, the decisions and the other material
that is neither design nor code to a separate branch that is never merged
into `main`, as a public sibling repository of the same owner does: its plan
sits alone on a branch that is never merged and never opened as a pull
request.

## Decision

- **The branch `plan` holds `PLAN.md`, `decisions/` and `log/`,** with a
  README and the checks. It is never merged into `main` and never opened as a
  pull request. Its checks run on push.
- **`main` and the phase branches hold design and code:** `docs/spec/`,
  `docs/sources.md`, `crates/`, `ts/`, `vectors/`, `results/`, `scripts/`,
  CI, `README.md` and `LICENSE`.
- **`results/` stays with the code.** Each result names the commit, the
  command and the input of the code it measured, so it belongs beside that
  code, and the specification cites it.
- **`CLAUDE.md` stays with the code.** It is the working agreement every
  session on the code must read, and it carries the public-repository rules.
  It now says which branch holds what.
- **The specification no longer cites decision records.** Where it did, it
  already gave the reason in place. Where it says that a phase will do
  something, its README points to the plan on this branch.
- **The Phase 1 pull request now targets `main`.** It carries the
  specification from Phase 0 and the code of Phase 1. Its earlier commits
  still add and change `PLAN.md`, `decisions/` and `log/`, and its last
  commit removes them, so a squash merge keeps them out of `main`'s history.
  How to merge is the owner's choice.

## Alternatives considered

- **Rewriting the phase branch's history** so that no commit on it ever held
  the plan. It would need a force push to published branches, and a squash
  merge gives `main` the same result.
- **`results/` on this branch**, as material that is not code. The
  specification and the code would then cite files that are not beside them.
- **`CLAUDE.md` on this branch.** Sessions that work on the code would not
  read the public-repository rules.
- **Renaming the branch to `PLAN`.** Two branches whose names differ only in
  case break clones on case-insensitive file systems, so `plan` keeps its
  name.
