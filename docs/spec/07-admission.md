# 07. Mempool admission

A node checks a ticket before it simulates the transaction that carries it.
A junk ticket is then refused at the cost of one signature check. A
transaction that fails validation after a valid ticket costs its sender that
ticket, because the node will not simulate under it again.

These rules filter traffic before the route's own rules run. They relax
nothing. On the ERC-4337 route every ERC-7562 rule still applies. A ticket-paid
operation is valid under ERC-7562 alone, so any compliant bundler can carry it.
A bundler with these rules carries it more cheaply, and its payers are not
exposed to duplicates.

## 1. The rules

**A-1. Recognise the payer without a list.** The issuer contract deploys each
payer with `CREATE2`, using a salt made from $\chi$ and the route, and the
route's template as init code. The salt is
$\mathrm{keccak256}(\chi \Vert \mathrm{route})$, with the route one byte:
`0x01` for ERC-4337 and `0x02` for frames. The init code is the same for every
key on a route, since a payer reads its configuration back from the issuer
contract as it is built (`06-route-4337.md`, section 1), and the issuer
contract publishes its hash for each route. So a node computes a key's payer
address from $\chi$ alone. It reads the issuer contract once per key, and caches the
result, to learn the key's scheme, window, $D$, bond and pot. A payer that is
not at its computed address is not a ticket payer, and these rules do not
apply to it.

**A-2. Verify the ticket, then the binding, then simulate.** The node rebuilds
$m$ as the payer would and runs the scheme's `verify`, then checks that
$\kappa$ signed the transaction:
- on the frames route, a proof frame with the claim
  $(\mathrm{verifier}, \kappa, 0)$, which the node verifies as part of the
  proof frames;
- on the ERC-4337 route, the binding signature over `userOpHash`, or, in
  the v0.8 fallback, over the digest of `06-route-4337.md`, section 2.1.

Only then does it ask the client to simulate. A failure at this step refuses
the transaction with `ErrTicketInvalid` or `ErrTicketUnbound`, without any
simulation.

**A-3. Inside the key's spending window.** The node refuses a ticket outside
its key's spending window, `start` to `end` $+ G$ (`01-ticket.md`,
section 1), both included, with `ErrTicketWindow`. It does not refuse a
ticket because its key is stopped. A stopped key's payer honours its tickets
until it runs dry (`04-escrow-and-caps.md`, section 3), so such a refusal
would turn away tickets the chain accepts, and A-7 already refuses once the
payer cannot cover one more. Version 2 refused a key whose bond was spent;
since Phase 2 the bond governs sales, not spends.

**A-4. One pending transaction per ticket.** The node holds at most one
pending transaction per payer and $\kappa$, and, in slot mode, per slot. It
refuses a second with `ErrTicketPending`. It accepts a replacement from the
same sender at the same nonce, signed again by the same $\kappa$, under the
route's usual fee-bump rule. So the ticket's holder can re-price its
transaction, and no one else can.

**A-5. Not already spent.** In key mode the node reads the payer's spent
record for $\kappa$, one storage read, and refuses a spent ticket with
`ErrTicketSpent`.

**A-6. One validation per ticket.** If simulation fails after A-2 passed,
the node records the payer and $\kappa$ until the key's spending window
ends, and refuses the ticket again with `ErrTicketUsed`. This is what makes a
junk
validation cost a ticket. Every ticket is backed by $D$ paid into a pot no
issuer can withdraw (`04-escrow-and-caps.md`). So a junk ticket costs
$D + f$ even to someone who is both issuer and sender, and cannot be minted
for nothing.

**A-7. Reserve against the payer.** The node reserves $D$ of the payer's
balance or deposit for each pending transaction it pays for. It refuses one
more than the payer can cover with `ErrPayerReserved`. With a payer capped at
$K \cdot D$, that is at most $K$ pending transactions per payer at each node.

**A-8. The payer is staked.** On the ERC-4337 route, the node refuses a payer
whose EntryPoint stake is below the chain's `MIN_STAKE_VALUE` or whose unstake
delay is below `MIN_UNSTAKE_DELAY`, with `ErrPayerUnstaked`. On the frames
route, the node applies the stake rule of the frames profile (section 2).

**The order.** The node runs the checks cheapest first, and the first that
fails gives the error: A-1, A-3, A-8, A-6, A-5, A-4, A-7, then A-2. A-1 reads
the payer and the issuer contract, which a node caches; A-3, A-8, A-6 and
A-4 compare numbers it holds; A-5 is one storage read; A-2's pairing check
costs the most. So a junk ticket under a used $\kappa$ is refused with
`ErrTicketUsed`, not `ErrTicketInvalid`, and two nodes give the same error
for the same transaction.

## 2. The frames profile

The starting point is the claim-gated admission proposal in exp-mempool-l2s,
version 6, with its clauses CG-1 to CG-12 and the conformance vectors that
skandha's frame pool plays (`docs/sources.md`). Phase 4 ports it to this
format:
- the bytes a ticket signs become `01-ticket.md`'s;
- the template becomes this repository's frames payer;
- the binding clause is no longer optional, since every ticket names
  $\kappa$;
- the stake clause is read alongside the key's bond.

Its rule of one proof per claim is A-6 here.

## 3. The ERC-4337 profile

This profile is new. It adds A-1 to A-8 in front of the simulation in an
ERC-4337 mempool. Under ERC-7562's reputation rules, an operation that enters
the mempool and is never included counts against its paymaster. A-4 and A-6
keep duplicates and repeated junk out of the mempool altogether, so they never
reach the paymaster's reputation.

What the node reads, for an operation whose `paymasterAndData` names a
paymaster:
- the paymaster's `CHI()`; a paymaster without it is not a ticket payer;
- the issuer contract's `INIT_CODE_HASH_4337()`, `keyOf(chi)` and `pkOf(chi)`;
- the EntryPoint's `getDepositInfo(payer)`, for the deposit, the stake and
  the unstake delay;
- the payer's `spent(kappa)`, and the latest block's timestamp.

It caches $\chi$ per payer and the public key per $\chi$, which do not
change. It takes the pending operations under a payer from its own mempool,
and reads $\kappa$, the sender and the nonce from each. It keeps the
(payer, $\kappa$) pairs of A-6 until `end` $+ G$, after which A-3 refuses the
ticket anyway. The replacement rule of A-4 is the mempool's own: a
replacement must also pass the mempool's fee bump.

A refusal is a JSON-RPC error that carries the profile's code in
`data.error`, under the codes ERC-4337 bundlers already return: `-32503`
(out of time range) for `ErrTicketWindow`, `-32505` (stake or unstake delay
too low) for `ErrPayerUnstaked`, `-32508` (the paymaster's deposit cannot
cover all pending operations) for `ErrPayerReserved`, and `-32501` (rejected
by the paymaster) for the others. These are the codes of skandha's
`rpc-error-codes.ts` at the commit in `skandha/README.md`.

Phase 3 built it in skandha (`skandha/`) and ran it
(`results/phase-3/attacks.json`). A duplicate, a copied binding, a junk
ticket, a slot-mode ticket from the wrong sender and a ticket whose
operation had failed simulation were each refused with no simulation at all,
where skandha without the profile simulated each, and admitted the duplicate
and the reused ticket. The valid operations, a re-priced replacement among
them, were admitted and included.

## 4. Conformance

Each profile ships with JSON vectors. A vector is a starting state, a
transaction and the verdict with its error. Every node implementation and the
reference must play the vectors identically. The ERC-4337 vectors are
`vectors/admission-4337.json`: the reference, `crates/ticket-admission`, and
skandha's profile both play them. Phase 4 ports the frames ones.

## 5. Errors

| Error | Rule |
| --- | --- |
| `ErrTicketInvalid` | A-2: the ticket does not verify under the payer's key |
| `ErrTicketUnbound` | A-2: $\kappa$ did not sign the transaction |
| `ErrTicketWindow` | A-3 |
| `ErrTicketPending` | A-4 |
| `ErrTicketSpent` | A-5 |
| `ErrTicketUsed` | A-6 |
| `ErrPayerReserved` | A-7 |
| `ErrPayerUnstaked` | A-8 |
