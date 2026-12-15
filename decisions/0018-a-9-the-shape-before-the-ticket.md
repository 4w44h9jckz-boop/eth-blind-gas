# 0018: A-9, the shape the payer requires, checked before the ticket

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 4 checkpoint.

**What happened.** The first full run of Phase 4, at `1ad7523`, sent under
valid tickets a transaction without the payer's post-op and one with an
expiry deadline past the key's window. Each failed simulation. A-6 then
recorded both tickets at node A, which refused their real transactions with
`ErrTicketUsed`. Without the profile, both real transactions were included.
That is "a ticket valid under this format is refused by a node", the first
way the plan named to show Phase 4 wrong, and it is recorded as such
(`results/phase-4/skandha-first-run.json` on the working branch).

**What changed after the result.** Both faults are in the transaction
itself. A-9 checks the shape the payer requires, from the transaction, after
A-1 and before the ticket, and refuses with `ErrTicketShape` without
simulating, so A-6 does not record the ticket. On frames the shape is the
payer's first four checks; on ERC-4337 it is the paymaster's first check,
the maximum cost at most $D$, which Phase 3's profile had also left to
simulation. The ERC-4337 vectors went to version 2. Phase 3's run, repeated
with the new profile, gave the same verdict for each of its 38 operations.

**What is left as it was.** A well-shaped transaction that fails simulation
still costs its ticket at that node: the final run shows it with a `pay`
frame given too little gas. That is A-6 as the spec chooses it, the refusal
Phase 3 counted as holding. On frames the `pay` frame's gas is constant for a
template, so A-9 could also hold that floor. Whether it should is open
(`docs/spec/07-admission.md`, section 6).

The plan's "would show it wrong" is not edited.
