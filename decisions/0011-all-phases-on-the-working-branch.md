# 0011: Phases 2 to 5 on the working branch; Phase 6 the write-up only

Date: 2026-12-15. Status: decided by the research owner.

## Context

Phase 1's pull request, `phase-1` into `main`, is open and waits for the
owner. The working agreement says that a phase starts only after the
previous checkpoint is approved, and that each phase reaches `main` by one
pull request from a branch `phase-N`.

The owner then said: "go ahead with all phase in current working branch",
and "for phase 6 do the write up only".

## Decision

- **Phases 2 to 5 are built one after another on the session's working
  branch,** `claude/amazing-turing-v0iugy`, without stopping at a checkpoint
  between them. No branch `phase-N` is made for them. `phase-1` stays where
  its pull request left it.
- **Each phase keeps its plan as written.** What it delivers, when it is done
  and what would show it wrong stay as `PLAN.md` states them, and each phase
  writes its results under `results/phase-N/` and its records here, as
  before. Each phase's commits name the phase.
- **Phase 6 is the write-up and the notes for the authors of ERC-7562 and
  EIP-8141, and nothing else.** No contract is deployed to any public
  network, Sepolia included, and no key is registered and no ticket sold
  anywhere but a local chain. Those acts stay the owner's, as the working
  agreement says, and the write-up says what a deployment would add.
- **How the work reaches `main` is the owner's choice:** one pull request
  from the working branch, or one per phase split from its commits. No pull
  request is opened for it without the owner asking.

## Why

The owner's instruction overrides the agreement's checkpoint and branch
rules for this run. Keeping each phase's claims and results separate keeps
what the checkpoints were for: each phase can still be read, and judged,
on its own.

## Alternatives considered

- **A branch per phase, stacked on the previous one.** Each would wait on an
  unmerged pull request, and the owner asked for the working branch.
- **Stopping at each checkpoint anyway.** The owner asked to go ahead.
