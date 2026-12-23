# 0032: Phase 8, the reveal count, the refusal, and the harness's runs

Date: 2026-12-23. Taken at the start of Phase 8, before any code or run.

1. **The count.** Every member computes it the same way, after the round's
   logs are fixed and before it finalizes, from public data only:
   - the dealers' signed logs;
   - the selection that Commonware's `observe` makes from them;
   - the previous round's count.
   Let $S$ be the selected dealers, $f_d$ the faults the old committee
   tolerates and $f_p$ those of the new one, and $t$ the new committee's
   quorum, so each dealing has degree $t - 1$. A dealer $i$ is *fixable* if
   its previous share was marked and $1 + f_p + r_i \ge t$, where $r_i$
   counts the reveals in its log. A player $j$ is *marked* if
   $|S \setminus (R_j \cup X)| \le f_d$, where $R_j$ is the dealers in $S$
   that revealed $j$'s dealing and $X$ the fixable dealers in $S$.
2. **The count misses no share the reveals expose.** Take any set of at most
   $f_d$ Byzantine dealers and $f_p$ Byzantine players that pool what they
   hold.
   - They know an honest dealer's dealing to $j$ only if the dealer revealed
     it, or if they know at least $t$ points of its polynomial.
   - Those points are its constant term, which is its previous share, the
     $f_p$ dealings sent to Byzantine players, and its reveals.
   - By induction, a known previous share of an honest member was marked, so
     a dealer whose polynomial is known is fixable.
   - Player $j$'s new share needs a dealing from every dealer in $S$, so it
     is known only if $S$ minus the Byzantine dealers lies in
     $R_j \cup X$, which makes $j$ marked.
   The count assumes nothing about who is Byzantine, so it can mark shares
   that no one knows. It does not see a share leaked some other way.
3. **The refusal.** A round in which the count marks any player is not
   finalized: every member keeps its current share, the round is recorded as
   refused, and the reshare may be tried again under a new round number.
   After three refused attempts in a row for one key, the committee asks for
   a fresh key generation under a new key.
4. **Why this rule is stricter than the plan's words.** The plan described a
   refusal "once the count could let $f$ Byzantine members reach the key's
   threshold". By the argument in Commonware's module documentation (Share
   Reveals, 2026.11.0), reveals alone leave the adversary at most $f$
   honest shares of a round besides its own $f$, which is $2f$, one short of
   $2f + 1$. A rule at the threshold would therefore never act. What reveals
   change is how many more shares the key needs:
   - without them, $f + 1$ more, from members' machines or other faults;
   - with them, as few as one.
   A round that is refused before anyone finalizes exposes no share in use,
   since points of a dealing whose constant term is unknown do not fix it.
   So the rule acts before the new shares exist, and it refuses as soon as
   one is marked.
5. **What the rule costs.** A member that does not acknowledge, crashed or
   Byzantine, has its dealings revealed by every honest dealer, which marks
   it. So a reshare must not list as a player a member that cannot answer;
   it should reshare to a committee without it. Under synchrony with every
   acknowledgement in time, no dealer reveals and the count is empty.
6. **The harness.**
   - Committees of 4 and 7 reshare to themselves, six rounds a run.
   - $f$ of the members are Byzantine: they follow the protocol, acknowledge
     every dealing, reveal nothing, and pool what they hold.
   - The adversary also controls delivery: it delays chosen honest members'
     acknowledgements past the dealers' deadline, and chosen dealers' logs
     past the selection.
   - In the first round with no share known, $f + 1$ honest dealers are
     selected and reveal the dealings of the other $f$ honest members.
   - Once $f$ honest shares are known, those $f$ holders are selected with
     one more honest dealer. That dealer reveals the dealings of the $f$
     honest members left out. Each known holder spends its $f$ reveals on
     honest members that are not targets, which fixes its polynomial.
   - From what the adversary holds, the harness works out every dealing and
     share it can by interpolation, checks each against the true value, and
     tries the key.
7. **The runs.**
   - Reveals only, with the count off and on.
   - Reveals and one leak: one honest member's share, of the first round in
     which reveals were made, is given to the adversary after that round.
     With the count off and on.
   - Every acknowledgement in time, with the count on: Phase 5's committees
     of 4, 5 and 7 in turn, as Phase 5 ran them, and each size resharing to
     itself.
   A share worked out from a refused round is reported apart: no member ever
   holds it.
