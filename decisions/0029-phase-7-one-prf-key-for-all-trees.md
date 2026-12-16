# 0029: One PRF key for all trees in R4

Date: 2026-12-16. The owner's choice, made after both choices were run end
to end (`results/phase-7/r4.json` at `84ff4a0` on the working branch). It
replaces `0026` item 4.

1. **R4 masks every tree's entries under one PRF key.** The input to the
   PRF names the tree, the leaf and the row, so the masks of different
   trees stay independent. A purchase is $k$ masks, $16 k$ rows, under the
   one key, and the issuer counts rows against that.
2. **The bound holds.** The issuer can no longer hold a buyer to one leaf a
   tree a purchase: a buyer may spend its rows unevenly across trees. The
   bound of `docs/spec/10-hash-ticket.md`, section 4, needs only the total.
   If $\sum_c |S_c| \le k q$, then $\prod_c |S_c| \le q^k$, by the
   inequality of arithmetic and geometric means, and the forgery
   probability is at most $\prod_c |S_c| / t^k$. The same holds for the
   deviating buyer of section 5, who spends $16 - u$ rows a leaf: the total
   is at most $16 k q / (16 - u)$, and the product at most
   $(16 q / (16 - u))^k$, as with a key per tree.
3. **What it saves.** A buyer runs one preprocessing with the issuer for
   each issuer key, instead of $k$. By Pool's own benchmark, that is
   1.68 MB both ways, covering 4,096 masks: 128 tickets at $k = 32$ and 256
   at $k = 16$. For a single ticket, as the driver runs it, it cut the
   preprocessing from 52.5 to 5.5 MB at $k = 32$ and from 26.3 to 3.5 MB at
   $k = 16$. The online bytes are unchanged, and the issuer's time differs by no
   more than it does between runs (`results/phase-7/r4.json` at `72884bb`).
4. **Kept for comparison.** `ticket-hash r4 SET per-tree` still runs a key
   per tree, and `contracts/measure7.py` records both. Every other figure,
   and the ticket spent on anvil, uses one key.
