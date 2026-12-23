# 0031: Phase 8, Sylvanite run by a driver beside the workspace, with no key reference registered

Date: 2026-12-23. Taken at the start of Phase 8, before any measurement.

1. **A driver beside the workspace, not a git dependency.** The plan asked
   for a git dependency pinned at `a9d52cd` if Sylvanite's crates build with
   this repository's toolchain. They do: `sylvanite` and the crates it needs
   built in release in 9.9 s with stable Rust 1.97.0 (a scratch crate with a
   path dependency, 2026-12-23). The departure is for cost: Cargo fetches a
   git dependency with its whole history, and the repository's history is
   726 MB (the size of `.git` in a local clone on 2026-12-23), which every
   checkout and CI run of this workspace would download for an experiment CI
   does not run, as it does not run Pool's. So, as `0028` did for Pool:
   - `ext/setup.sh` makes a blobless, sparse clone of the repository with
     only `notes/000005-pq-voprf`, checks out `a9d52cd` and checks the
     commit;
   - `ext/r4s` is a Rust program with a workspace of its own, built with
     this repository's stable toolchain, not the nightly that the note's
     `rust-toolchain.toml` pins. It depends on the note's crates by path;
   - `crates/ticket-hash` runs it as a process, as it runs `ext/r4`, and
     does the rest of the purchase itself.
2. **The driver does Sylvanite's part only.** One run is one purchase:
   - it generates the issuer's key and times it;
   - it builds the masks of every entry with the key's evaluator;
   - it validates the key as the buyer;
   - it carries the buyer's request and the issuer's answer over a
     localhost socket whose bytes it counts.
   It checks every output the buyer gets against the evaluator in the clear.
3. **The PRF's input and the mask.** One Sylvanite key for all trees, as
   `0029` chose for Pool. Entry $i$ of tree $c$ is evaluated on the 8 bytes
   `be32(c) || be32(i)` with an empty tag. Its mask is the first 18 bytes of
   the 56-byte output.
4. **The suites and sets.** B192 takes exactly 31 inputs a request, so it
   runs at the three sets with $k = 31$, one request a ticket. V192 takes
   one, so it runs at Phase 7's six sets, with the $k$ requests of a ticket
   in one message and the $k$ answers in one, for one round trip. The table
   is built on every hardware thread; the issuer's time per key is reported
   as the threads' time added up, and the wall time beside it.
5. **No key reference is registered, and `pk` stays 42 bytes.** The buyer
   validates the key's proof with `PublicKey::validate_any`, which checks
   the proof whatever the key. Sylvanite's privacy claim is for a key the
   client has validated (its README at `a9d52cd`). Its interface notes that
   unlinkability needs every client to use the same key. That holds where
   outputs are shown later, as tokens are. Here no output leaves the buyer:
   the masks only unmask the buyer's entries, and the ticket shows leaves,
   which $\chi$ already binds through the root. An issuer that gave one
   buyer a key of its own would have to give it a table of its own as well,
   or the leaf hashes would catch the wrong masks. Either way the leaves are
   the ones every buyer gets, so a key per buyer links nothing.
6. **Altered answers.** For each suite, 10,000 trials, each against a fresh
   request on fresh random inputs. Four alterations are taken in turn:
   - one slot of the answer, chosen at random, multiplied by a random
     nonzero constant;
   - every slot multiplied, each with probability 1/2;
   - the request decrypted under another key;
   - one bit of the encoded answer, chosen at random, flipped.
   The first three are built from Sylvanite's core functions, as its own
   test `cheating_server` in `code/sylvanite/tests/api.rs` at `a9d52cd`
   builds a cheating server. A trial counts as accepted if the buyer's
   finalize returns outputs.
7. **The issuer's view.** It is measured at `q8-k31-a13` with B192, 5,000
   sessions under each of two fixed messages whose indices differ in every
   tree. The tests are Phase 1's family:
   - the proportion of ones at every bit of the request;
   - Kolmogorov-Smirnov on the request's Hamming weight, and on 64 of its
     16-bit words spread evenly through it;
   - all judged together by Bonferroni at $\alpha = 0.001$.
   The control is a buyer that appends its first index to the request, over
   1,000 sessions each; it must be told apart.

Note, 2026-12-23, before the view run: Sylvanite's requests vary in length
from session to session; a smoke test of the driver gave B192 requests of
183,328 and 182,376 bytes. Two changes to item 7 follow, made before any
view session was generated.
- The control prepends its first index instead of appending it, since an
  appended index would land at a different position in each request and no
  per-bit test could see it.
- The family adds a Kolmogorov-Smirnov test on the request's length, and
  tests the bits of the shortest request's length twice: counted from the
  start and from the end.
