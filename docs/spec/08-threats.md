# 08. Threats, and what would show the design wrong

## 1. Adversaries

| Adversary | Wants | What stops it, or bounds it |
| --- | --- | --- |
| the issuers, all of them colluding | to link a ticket to its purchase | perfect blindness (`02-schemes.md`): requests are uniform whatever the message, and the buyer checks the key and the answer itself. They still see every purchase and its timing |
| $t$ issuers colluding | to mint tickets for themselves | refills are at most $K \cdot D$ per payer and once a block, so a forger takes at most that per block. The circuit breaker trips by the redemption count or on evidence of unspent tickets, and burns the whole bond (`04-escrow-and-caps.md`, section 3). The loss is bounded by the key's pot, not by $K \cdot D$: Phase 2 showed the count alone trips only once the pot is empty (`results/phase-2/forgery.json`) |
| the issuers | to refuse a buyer | the refusal is public: the request expires, the buyer is refunded, and $b$ of the bond burns (`03-issuance.md`) |
| one issuer | to make the committee's answers fail by answering wrongly | each partial answer is signed and checked before it is combined; a wrong one is left out and blamed with evidence anyone can check (`03-issuance.md`, section 3.2) |
| an old committee that kept its shares | to sign after its key was handed on | nothing on chain: an old quorum still signs, which Phase 5 showed on both routes. It counts as one more set of $t$ colluding issuers, and its members are trusted to erase their shares (`03-issuance.md`, section 3.3) |
| $f$ Byzantine issuers across reshares, while some honest issuers' acknowledgements arrive late | to rebuild an honest issuer's share from revealed dealings, and the key once enough are known | the reveal count: each round counts, from the public logs and before any member finalizes, the shares that could be known, and a round that marks any is refused; after three refusals in a row the committee generates a fresh key (`03-issuance.md`, section 3.4). A dealer reveals, in its public log, its dealing to each player that did not acknowledge it in time. A Byzantine player that stays silent forces only reveals of the dealings sent to itself, which it holds already, and while every acknowledgement arrives in time no honest dealer reveals an honest player's dealing (the module documentation cited in section 3). Late acknowledgements, as across a partition, change that: an honest player's share is known once $f + 1$ honest dealers reveal their dealings to it, beside the $f$ that Byzantine dealers sent. A share leaked some other way, such as from a member's machine, serves the same. A known share carries into the next reshare: its holder deals from a polynomial whose constant term is that share. With $n = 3f + 1$, as in our committees of 4 and 7, the known share, the $f$ dealings sent to Byzantine players and $f$ more that the holder reveals to honest players whose acknowledgements are late fix that polynomial. Then every dealing it makes can be worked out, and an honest player's new share follows from $f$ further reveals of its dealings, while `Output::revealed` may not list that player. The key stays safe only while the adversary knew at most $f$ honest players' previous shares (section 3). The issuers do not read `Output::revealed`; they count instead (`crates/ticket-issuer/src/reveals.rs`). Phase 8's harness ran the attack: with the count off it worked out $f$ honest shares in every reshare, which `Output::revealed` listed only in the first, and with one leaked share it had the key in the first reshare; with the count on, every attacked reshare was refused and no share in use was worked out. The count does not see a share leaked some other way: with one leak and the count on, the harness worked out $f$ honest shares a reshare that the count had not marked, though not the key (`results/phase-8/reveals.json`) |
| a buyer | more tickets than it paid for | one answer settles one paid request recorded on chain |
| a ticket's holder | to spend it twice | slot mode: the protocol's nonce. Key mode: the payer's spent record. Across payers: $m$ names its payer (`01-ticket.md`) |
| a ticket's holder | to grief a payer, and everyone bundled with it, with duplicates | one pending transaction per ticket at a node (A-4), and slot mode for a wallet that can wait. Without A-4, one duplicate made skandha cancel every operation bundled with it (`06-route-4337.md`, section 5) |
| anyone who sees a pending transaction | to copy its ticket onto another transaction | $\kappa$ signs the transaction, so a copy with any covered field changed is not paid for |
| anyone who sees a pending transaction | to copy the transaction without its ticket, paid another way | the account's own signature covers its payer on both routes: the frames signature hash, and `userOpHash` with `paymasterAndData`. An account whose validation approves anything is not protected, by this or by anything else |
| a key chosen to break blindness | to make requests linkable | `checkKey` and the wallet check that the key is in its subgroup, and the wallet accepts only schemes on its own list |
| an observer of the chain | to link by timing, by $D$ or by crowd size | a random delay between purchase and spend, a stock bought in the background, and one key per scheme, $D$ and window. The crowd is the buyers under one key, and no more |
| a node or bundler | to link a spend to the network address that sent it | out of scope: transport privacy, such as sending through Tor |
| a read server | to learn who reads, and what | PIR hides what is read, under LWE. The ticket hides who, among every purchase under $\chi$, gas and read alike (`09-reads.md`, section 4). The server sees when, and the network address, as a node does |
| a quantum adversary | to forge tickets | BLS unforgeability falls, and blindness does not. Past purchases stay unlinkable, and the loss is bounded as for $t$ colluding issuers. A key lives for one window, and the zero-knowledge successor is reserved |

## 2. What would show it wrong

Each is written before any code, and is not edited after a result is seen.

- **Privacy.** The issuers' whole view (every purchase, request and answer)
  predicts which purchase paid for which spend better than the timing of
  purchases and spends alone does. Or an answer on chain equals, or is
  computable from, a ticket on chain without the blinding factor.
- **Binding.** On either route, a transaction that differs from the one
  $\kappa$ signed, in any field the binding covers, is paid for by the
  ticket.
- **One spend.** One ticket pays for two transactions, at one payer or across
  payers or routes.
- **Solvency.** At some block, a key's pot plus what its payers hold is less
  than $(\mathrm{issued}_\chi - \mathrm{redeemed}_\chi) \cdot D$. Or a payer
  holds more than $K \cdot D$ after a refill.
- **Fair exchange.** A buyer's $D + f$ is taken without a correct answer, or
  is not refunded once $B$ blocks have passed.
- **Admission.** At a node with the profile:
  - a junk ticket reaches simulation;
  - a valid ticket is refused;
  - a second transaction under one ticket enters the mempool.
- **ERC-4337 compatibility.** A bundler that enforces ERC-7562 refuses a
  ticket-paid operation whose paymaster is staked, for a reason other than
  the ticket's own validity.
- **Gas.** On the ERC-4337 route, the paymaster's validation exceeds
  `MAX_VERIFICATION_GAS`. On the frames route, it exceeds the budget of the
  chain it runs on (already known: it exceeds EIP-8141's 100,000).

Phase 5 added two, from the plan, written before its code:
- **Resharing.** A reshare changes the key, or the new committee cannot
  sign.
- **Reads.** A read server can tell a read ticket from a gas ticket's buyer
  beyond the shared crowd.

Phase 8 added three, from the plan, written before its code:
- **The count.** With the count on, the harness works out a share that the
  count had not marked, or learns the key.
- **The refusal.** With every acknowledgement in time, the daemon refuses a
  reshare.
- **The threat.** With the count off, the harness cannot work out the share
  that section 3 says it can.

## 3. Known limits

- The crowd is the buyers under one key in one window. A new key, a small
  market or a short window makes it small.
- A purchase is public. A wallet that buys only when it needs to spend is
  linked by timing.
- The issuers are a new party trusted with liveness and with the escrow they
  can mint against. A forgery can take a key's whole pot, at $K \cdot D$ per
  payer per block; what deters it is the bond it burns once shown
  (`04-escrow-and-caps.md`, section 3).
- The default scheme is not post-quantum for unforgeability.
- On the frames route, the check is over EIP-8141's `MAX_VERIFY_GAS`, and a
  non-canonical payer sponsors one pending transaction at a time
  (`05-route-frames.md`, section 4).
- Resharing a key to a new committee leaves the old shares able to sign,
  unless their holders erase them. Phase 5 measured it: after two reshares,
  the first committee's answers were accepted and its tickets spent on both
  routes (`03-issuance.md`, section 3.3).
- Revealed shares are counted across reshares since Phase 8, and a leaked
  share is not. The module documentation of `commonware-cryptography`
  2026.11.0, the version this build pins, warns that a share revealed in one
  reshare, with later reveals, lets the adversary derive an honest player's
  new share, which `Output::revealed` may not list. It keeps the shared
  secret safe only if the adversary knew at most $f$ honest players'
  previous shares. The same documentation argues that while every
  acknowledgement arrives in time, honest dealers make at most $f$ reveals
  and none of an honest player's dealing; the reveals that matter need
  acknowledgements that arrive late, as across a partition, or a share
  leaked some other way (`src/bls12381/dkg/feldman_desmedt.rs`, section
  "Share Reveals", read 2026-12-23; repository `commonwarexyz/monorepo` at
  commit `2a4fd93e2253748188ebcb17fe6ce9e4d7eff7bc`; the passage is not in
  2026.10.0, built from `92a2f68a0e131c8b69de41e84aec37da6280f212`, both read
  from crates.io on 2026-12-23). The count of `03-issuance.md`, section 3.4,
  marks every share the public logs could fix and refuses the round. Phase
  5's committees, run again with the count on, revealed nothing and were
  never refused. A share leaked from a member's machine is invisible to the
  count: with one such leak, the harness kept $2f$ shares of each later
  sharing, one short of the key, with the count marking none of them. A
  second leak of the same sharing would give the key. A committee that may
  have leaked a share should take a fresh key rather than reshare
  (`results/phase-8/reveals.json`).
- The committee's unforgeability is argued here, not proved. The nearest
  proof route is note 000010 of `anthropics/crypto-notes` (a framework for
  threshold protocols with linear openings, at commit `a9d52cd`, read
  2026-12-23). It places BLS in its evaluation class, one opening
  $x \cdot H(m)$ from the key alone with no simulation error, and shows a
  committee that behaves as one signer on the inputs it accepts. It assumes
  static corruption and shares from a trusted dealer, and proves three ways
  of opening: Shamir openings with ideal tags, MAC openings and sums. It
  does not cover a key from a distributed key generation, partial answers
  checked by a pairing against each member's public share, or one-more
  unforgeability, which a blind scheme needs; and its adaptive results
  require that no public image of a single share exist, while each
  $\mathrm{pk}_i$ is one. Resharing, in its model too, leaves the old
  members' shares working.
- A blamed issuer loses nothing on chain yet (`03-issuance.md`, section 6).
- A read server is not paid on chain in this build (`09-reads.md`,
  section 5).
