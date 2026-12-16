# 0027: The 0x05 payer beside TicketPaymaster, deployed by a stand-in

Date: 2026-12-16.

1. **A sibling contract, `HashTicketPaymaster.sol`, not a change to
   `TicketPaymaster.sol`.** The two differ only in the check and in the
   length of `pay`, which follows from the key's shape. Changing
   `TicketPaymaster` would change its init code, and with it the payer
   addresses, fixtures and vectors of Phases 2 to 5.
2. **A stand-in deploys it** (`contracts/test/utils/HashHost.sol`): it
   serves `payerConfig` as `TicketIssuer` does and computes $\chi$ with
   scheme `0x05`. `TicketIssuer` registers `0x01` only, and a `0x05` key
   needs what it does not have: a purchase cap of $q$, payment without an
   on-chain request or answer, and a template per scheme. Those are argued
   in `docs/spec/10-hash-ticket.md` and recorded there as not built.
3. **The ticket spent on anvil was fetched by R2.** The fewest bytes per
   ticket are R4's, but R4's oblivious PRF was not run here (`0026`), so the
   end-to-end spend uses the retrieval with the fewest bytes among those run
   end to end, and the results say so.
4. **The check is compiled Solidity with an inline-assembly loop**, at about
   270 gas a keccak call. leanSPHINCS's generated verifier states about 101.
   The gap is recorded, not closed: the claim at stake is whether the check
   fits the budgets, and it does at every set measured for ERC-4337.
