# 0022: resharing, and how it is measured

Date: 2026-12-16. Status: proposed here, for the owner to confirm at the
Phase 5 checkpoint.

1. **Commonware's `feldman_desmedt` protocol for both the key generation and
   the reshare**, with the old players as the reshare's dealers, each dealing
   from its old share, and the quorum $n - \lfloor (n-1)/3 \rfloor$. A
   committee is named by its history of steps `N:ROUND:SEED`, so the daemon,
   the tests and the run rebuild the same shares from it.
2. **Measured in one process, with no network.** Each round counts its
   messages and bytes by their encodings, and times each dealer, each player
   and each log check. A member's time is taken as the slowest dealer's plus
   the slowest player's plus every log check, which is what a member waits on
   with the members in parallel. Round trips are left out and stated as such.
   The sizes, 4 to 4 up to 16 to 31, were fixed in the code before the first
   run.
3. **Old shares are recorded twice.** Offline, an old quorum's signature is
   checked after each reshare, and a quorum that mixes old and new shares is
   checked to fail. On chain, the first committee is started again after the
   key has passed to the third, answers a purchase on each chain, and the
   tickets are spent. The plan asked only that it be recorded; both show
   that it holds.
4. **The run's committees are 4, then 5, then 7.** Small enough to replay
   in a fraction of a second at the daemon's start, and each reshare changes
   the size, so that the quorum changes too.
