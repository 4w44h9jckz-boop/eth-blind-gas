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
ticket spent in the grace period sits in a smaller crowd.
Phase 2 sets $G$ to one day (`results/phase-2/parameters.json`): long enough
for a ticket bought just before `end` to be answered within $B$ blocks and
then spent after the wallet's random delay, and short against a window of
weeks. Throughout this specification, "the key's spending window" means
`start` to `end` $+ G$. A registration requires $0 <$ `start` $<$ `end`.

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
| $\rho$ | 32 | a salt the issuers cannot predict (section 3.1) |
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
- **ERC-4337.** $\kappa$ signs `userOpHash`, and its signature goes in
  EntryPoint v0.9's `paymasterSignature`, which `userOpHash` leaves out. So
  the binding covers every field of the `UserOperation`, the ticket included,
  and not the account's signature (`06-route-4337.md`, section 2). EntryPoint
  v0.8 has no such field. A digest of the route's own is its fallback
  (`06-route-4337.md`, section 2.1).

### 3.1 Deriving a ticket's secrets from the seed (version 1)

A wallet derives each ticket's $\kappa$, blinding factor $r$ and salt $\rho$
from a 32-byte seed and the ticket's path:

$$\mathrm{path} = \mathrm{seed} \Vert \chi \Vert P \Vert \mathrm{mode} \Vert \mathrm{index}$$

93 bytes, with `index` a counter of 8 bytes that the wallet keeps per $\chi$,
payer and mode. With RFC 9380's `expand_message_xmd` on SHA-256 and its
`hash_to_field` with $L = 48$ bytes:
- $\kappa$'s secret key is `hash_to_field` of the path into the integers
  modulo secp256k1's group order $n$, under the tag
  `ETH_BLIND_GAS_WALLET_V1_KAPPA`, written as 32 bytes;
- $r$ is `hash_to_field` of the path into BLS12-381's scalar field, under the
  tag `ETH_BLIND_GAS_WALLET_V1_BLIND`. This is Commonware's `Scalar::map`;
- $\rho$ is the first 32 bytes of `expand_message_xmd` of the path, under the
  tag `ETH_BLIND_GAS_WALLET_V1_SALT`.

A zero secret key or a zero $r$ is refused; neither happens except with
probability about $2^{-255}$. So a wallet restored from its seed can find
every ticket it bought, unblind an answer that arrived after it lost its
state, and spend what is unspent. `crates/ticket-wallet` and `ts/ticket`
implement this, and `vectors/tickets.json` fixes it.

**What deriving $r$ costs.** With $r$ drawn at random, a request says nothing
about its message even to an issuer with unbounded computation (`02-schemes.md`,
section 4.1). With $r$ derived, all of a wallet's blinding factors are fixed by
its 256-bit seed. An issuer that searched every seed could recompute them and
link each request to its ticket. That search is $2^{256}$ evaluations of
SHA-256, or about $2^{128}$ with Grover's algorithm, so blindness then rests on
the secrecy of the seed and on SHA-256 as a pseudorandom function. Deriving
$\kappa$ already put the same condition on the unlinkability of one wallet's
spends to each other. A wallet derives $r$ by default. It MAY draw $r$ at
random instead and keep it until the answer arrives. The choice is the
wallet's alone, invisible to everyone else.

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

$$\mathrm{pay} = \mathrm{mode} \Vert \kappa \Vert \rho \Vert \sigma$$

- $\sigma$ is the ticket, in the scheme's encoding: 128 bytes for threshold
  blind BLS.
- $\kappa$'s binding signature is carried beside `pay`, not in it
  (section 3). On the ERC-4337 route it is 65 bytes, `r || s || v`, over the
  raw 32-byte hash with no prefix, as OpenZeppelin's `ECDSA.recover` reads it
  in the reference `SimpleAccount` of EntryPoint v0.9.0. A verifier refuses
  it, in this order, if it is not 65 bytes (`length`), if $v$ is not 27 or 28
  (`bad_v`), if $r$ or $s$ is zero or not below $n$ (`bad_scalar`), if
  $s > n / 2$ (`high_s`), if no key recovers (`recover`), or if the key
  recovered is not $\kappa$ (`wrong_signer`). A signer produces the low-$s$
  form with RFC 6979's deterministic nonce. It is carried:
  - on the ERC-4337 route, as 65 bytes, `r || s || v`, in EntryPoint v0.9's
    `paymasterSignature`. In the v0.8 fallback it is appended to `pay`;
  - on the frames route, as a proof frame.

The payer rebuilds $m$ from its own $\chi$, its own address, the carried mode,
$\kappa$ and $\rho$, and, in slot mode, from the transaction's own sender and
nonce. Nothing in $m$ is taken on trust from the carried bytes except
$\kappa$ and $\rho$, which the signature covers.

## 6. Encodings

- A G1 point is EIP-2537's 128 bytes: $x \Vert y$, each a 64-byte big-endian
  field element with 16 leading zero bytes. A G2 point is 256 bytes:
  $x_0 \Vert x_1 \Vert y_0 \Vert y_1$, where $x = x_0 + x_1 u$.
- A decoder refuses a point, and names the first rule it breaks, in this
  order:
  1. `length`: not 128 bytes for G1, or 256 for G2;
  2. `padding`: a coordinate's 16 leading bytes are not zero;
  3. `not_in_field`: a coordinate is not below $p$;
  4. `infinity`: every byte is zero, which is EIP-2537's encoding of the
     point at infinity. A ticket, an answer and a key are never at infinity;
  5. `not_on_curve`;
  6. `not_in_subgroup`: on the curve, outside the prime-order subgroup.

  `vectors/points.json` holds a case for each.
- An address is 20 bytes, a salt 32 bytes, and a nonce 32 bytes: ERC-4337's
  192-bit key and 64-bit sequence, or the frames nonce as a 32-byte word.

## 7. Open in this document

- How the frames route enforces the epoch window. EIP-8141 bans `TIMESTAMP`
  during validation, except inside its canonical expiry verifier. So either
  the payer requires the transaction to carry an expiry no later than the
  key's `end` $+ G$, or the spending window is enforced only by nodes at
  admission and by the escrow's count. The ERC-4337 route enforces it with
  `validAfter` and `validUntil`.
