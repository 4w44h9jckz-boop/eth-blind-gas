# 01. The ticket

## 1. The key a ticket is issued under

The issuer contract registers each key (`03-issuance.md`). A registration
fixes:
- `scheme`, one byte, the scheme's entry in the list (`02-schemes.md`);
- `pk`, the public key in the scheme's encoding;
- the epoch window, `start` and `end`, as Unix seconds;
- $D$ and $f$, in wei.

Its identifier is

$$\chi = \mathrm{keccak256}(\mathrm{chainId} \Vert I \Vert \mathrm{scheme} \Vert \mathrm{keccak256}(\mathrm{pk}) \Vert \mathrm{start} \Vert \mathrm{end} \Vert D \Vert f)$$

where $I$ is the issuer contract's address. Here `chainId` is 32 bytes,
`start` and `end` 8 bytes each, and $D$ and $f$ 32 bytes each. A payer is
deployed for one $\chi$ and holds $\chi$, `pk` and the scheme in its code. So a
payer reads the scheme, the denomination and the window from its own code,
never from the ticket or the transaction. A ticket cannot claim a larger $D$
or another scheme than its key was registered with.

**Buying and spending.** A ticket can be bought from `start` until `end`, and
spent from `start` until `end` $+ G$. The grace period $G$ is a constant of
the issuer contract, the same for every key it registers, so $\chi$ fixes it
through $I$. It lets a ticket bought just before `end` still be spent. Each
ticket spent in the grace period sits in a smaller crowd (`decisions/0002`).
Phase 2 proposes $G$. Throughout this specification, "the key's spending
window" means `start` to `end` $+ G$.

**One key per scheme, denomination and epoch window.** Each further key under
the same terms splits the crowd. The issuer contract refuses a registration
from the same registrant whose window overlaps one of that registrant's keys
with the same scheme and $D$. A wallet SHOULD refuse to buy under a key that
has such an overlap with another registrant's key, and SHOULD prefer the key
with more tickets issued.

## 2. The message

The message a ticket signs is

$$m = \mathtt{0x01} \Vert \chi \Vert P \Vert \mathrm{mode} \Vert \kappa \Vert \rho \thinspace [\Vert \thinspace \mathrm{slot}]$$

| Field | Bytes | Meaning |
| --- | ---: | --- |
| version | 1 | `0x01` |
| $\chi$ | 32 | the key's identifier |
| $P$ | 20 | the payer that may pay for it: one payer per key and route |
| mode | 1 | `0x01` key mode, `0x02` slot mode (section 4) |
| $\kappa$ | 20 | the address of a one-time secp256k1 key the buyer chose |
| $\rho$ | 32 | a salt, 32 random bytes |
| slot | 0 or 52 | slot mode only: the sender and its nonce (section 4) |

In key mode $m$ is 106 bytes. In slot mode it is 158 bytes.

$m$ names its payer. A key has at most one payer per route, and each payer
keeps its own record of what has been spent. A ticket that every payer
accepted could be spent once at each. Naming the payer does not shrink the
crowd. The issuers never see $m$, so a spend at $P$ hides among every ticket
issued under $\chi$.

Each scheme says how it hashes $m$, under a domain tag of its own
(`02-schemes.md`).

## 3. The binding: a one-time key that signs the transaction

Every ticket names a one-time key $\kappa$. A payer pays only for a
transaction that $\kappa$ has signed. The buyer derives $\kappa$, blinds a
message that names it, and the issuers sign without seeing it. So:
- **No one can copy the ticket.** A copy of the transaction with any covered
  field changed is not paid for: a higher priority fee, other call data,
  another sender or another payer.
- **The issuers cannot link it.** They never see $\kappa$. It is used once,
  and SHOULD be derived from the wallet's seed under a path of its own, so a
  wallet restored from its seed can still spend its unspent tickets.

What $\kappa$ signs depends on the route:
- **Frames.** $\kappa$ signs the transaction's canonical signature hash, in a
  `PROOF` frame. Its claim is EIP-8141's secp256k1 verifier, $\kappa$ as the
  key, and a zero message, which stands for the canonical signature hash. The
  protocol verifies every proof frame before any other frame runs. The payer
  checks the claim with `HASCLAIM` (`05-route-frames.md`).
- **ERC-4337.** $\kappa$ signs a binding digest that covers every field of the
  `UserOperation` that decides what it does or what it costs. It does not
  cover the account's signature or the ticket itself (`06-route-4337.md`,
  section 2). On EntryPoint v0.8 it cannot simply be `userOpHash`, which
  covers `paymasterAndData`, where $\kappa$'s signature goes. On v0.9 it can:
  the signature goes in `paymasterSignature`, which `userOpHash` leaves out
  (`06-route-4337.md`, section 2.1).

## 4. The two spent rules

A ticket is spent once. The mode in $m$ says what records that.

**Slot mode: the protocol's nonce.** $m$ also names the slot: the sender and
its nonce, 20 + 32 bytes. On the frames route that is the transaction's sender
and nonce, as `TXPARAM` reads them. On the ERC-4337 route it is the operation's
sender and EntryPoint nonce. If EIP-8250's keyed nonces are adopted, the frames
slot gains the nonce keys. EIP-8141 currently reserves them, and requires the
list to be empty.

A slot is consumed once by the protocol, so the ticket is too. The payer reads
and writes no storage. The cost is that the buyer must know the sender and its
nonce when it buys, so it buys after the funds arrive, close in time to the
spend.

**Key mode: the payer's record.** The payer records $\kappa$ as spent, and
refuses a ticket whose $\kappa$ it has seen. The buyer can buy long before it
knows which sender will spend, which is what lets a wallet keep a stock of
tickets and spend one at once. The cost is a storage write during validation.
Under ERC-7562, that requires the paymaster to be staked
(`06-route-4337.md`, section 3).

| Route | Slot mode | Key mode |
| --- | --- | --- |
| frames | yes, the only mode | no: a payer in a public-mempool `VERIFY` frame reads no storage |
| ERC-4337 | yes, for a wallet that can wait | yes, the default |

## 5. What a transaction carries

The payer's data is

$$\mathrm{pay} = \mathrm{mode} \Vert \kappa \Vert \rho \Vert \sigma \thinspace [\Vert \thinspace \mathrm{bind}]$$

- $\sigma$ is the ticket, in the scheme's encoding: 128 bytes for threshold
  blind BLS.
- `bind` is $\kappa$'s 65-byte signature, `r || s || v`, on the ERC-4337
  route only. On the frames route it is a signature entry of the transaction.

The payer rebuilds $m$ from its own $\chi$, its own address, the carried mode,
$\kappa$ and $\rho$, and, in slot mode, from the transaction's own sender and
nonce. Nothing in $m$ is taken on trust from the carried bytes except
$\kappa$ and $\rho$, which the signature covers.

## 6. Encodings

- A G1 point is EIP-2537's 128 bytes: $x \Vert y$, each a 64-byte big-endian
  field element with 16 leading zero bytes. A G2 point is 256 bytes:
  $x_0 \Vert x_1 \Vert y_0 \Vert y_1$. Phase 1's vectors include points that
  must be refused: off the curve, out of the subgroup, at infinity, or with
  nonzero padding.
- An address is 20 bytes, a salt 32 bytes, and a nonce 32 bytes: ERC-4337's
  192-bit key and 64-bit sequence, or the frames nonce as a 32-byte word.

## 7. Open in this document

- How the frames route enforces the epoch window. EIP-8141 bans `TIMESTAMP`
  during validation, except inside its canonical expiry verifier. So either
  the payer requires the transaction to carry an expiry no later than the
  key's `end` $+ G$, or the spending window is enforced only by nodes at
  admission and by the escrow's count. The ERC-4337 route enforces it with
  `validAfter` and `validUntil`.
