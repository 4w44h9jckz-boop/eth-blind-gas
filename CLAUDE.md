# Working agreement for this repository

This repository is public. Everything pushed to it, on any branch, is published
at once. Read the plan first, `PLAN.md` on the branch `plan`
(`git show origin/plan:PLAN.md`), then `docs/spec/README.md`.

## Branches

- **`main`, and the branches that reach it, hold design and code only:** the
  specification, its sources, the code, the vectors, the measured results and
  the checks. Each phase is built on a branch `phase-N` and reaches `main` by
  one pull request, which the research owner merges.
- **The branch `plan` holds everything else:** `PLAN.md`, `decisions/` and
  `log/`. It is never merged into `main` and never opened as a pull request.
  Commit to it directly, for instance from a worktree
  (`git worktree add ../plan plan`), and run its `scripts/check-all.sh`
  before pushing.
- A file on the other branch is cited with the branch named, as in "`PLAN.md`
  on the branch `plan`".

## It stands on its own

- **Self-contained.** Every claim here is argued here or rests on a public
  source cited by URL or by repository and commit. Nothing points to an
  unpublished document, and nothing depends on one to be understood.
- **No private names.** Do not name a private repository, an unpublished draft
  or an unpublished paper, on any branch, in code, comments, commit messages or
  pull request text. `scripts/check-names.py` holds a list of such names as
  SHA-256 hashes only and fails the build on a match. If you need a fact that
  only an unpublished source holds, state the mechanism and measure it here.
- **No unpublished results.** Do not state theorems, bounds, thresholds or
  measured figures from unpublished work. Build the mechanism and measure it.
- **Cite public sources.** EIPs and ERCs from eips.ethereum.org or the
  ethereum/EIPs and ethereum/ERCs repositories; papers by venue and year; code
  by repository and commit. Where only secondary coverage exists, say so.
- **Public sibling repositories may be named and cited** by URL and commit:
  those listed in `docs/sources.md`. A path inside them that contains a private
  name is described, not quoted.

## Evidence

- Every number carries its source. A quoted number names the document and the
  date it was read. A measured number names the commit, the command and the
  input it came from, and has a file under `results/` once code exists.
- **"Would show it wrong" is fixed before the work.** Each phase in the plan
  states what would show its claim wrong. Do not edit it after seeing a result.
  A result that shows a claim wrong is reported as plainly as one that confirms
  it.
- A transaction worth keeping becomes a fixture that the tests check offline.
  Testnets relaunch, and their hashes do not last.

## Acts that are the research owner's

- merging any pull request;
- posting on a forum or a call;
- deploying a contract to any public network, Sepolia included;
- registering a key or selling tickets anywhere but a local chain.

## Keys

A testnet key comes from the environment as `PRIVATE_KEY`. Never commit it,
print it or paste it anywhere. Local chains use their own development keys.

## Process

- Plan before doing. Work proceeds phase by phase; a phase starts only after
  the previous checkpoint has been approved by the research owner.
- Every session appends an entry to `log/YYYY-MM-DD.md` on the branch `plan`,
  with Done, Learned, Open questions, Next.
- Every non-obvious choice gets a numbered record in `decisions/` on the
  branch `plan`.
- One pull request per phase. Its description says what the branch actually
  contains.
- Be frugal with subagents; prefer doing the work directly.

## Writing

- Documents use ASCII characters only. Transliterate names and put symbols in
  LaTeX. `scripts/check-ascii.sh` enforces this.
- Mathematics is LaTeX: inline as `$...$`, display as `$$...$$` on lines of
  their own. Keep identifiers that contain an underscore out of math; name them
  in backticks instead.
- Cite a file in this repository by its path in backticks. A path that does
  not exist yet appears only where a plan says it will be made, such as the
  plan's target layout.

## Toolchain (from Phase 1)

- Rust, stable, for the ticket core, the wallet side and the issuers, on
  Commonware's `commonware-cryptography`.
- Foundry with a pinned `solc_version` for the contracts.
- TypeScript only where it meets a mempool node.
- C++20 only in `ext/r4/`, the driver that runs Pool's oblivious PRF, which
  is C++ (`decisions/0028` on the branch `plan`).
- Python 3 for the checks in `scripts/`.

Run `scripts/check-all.sh` before committing. CI runs the same checks.
