# 0033: Phase 8, a run added after the runs, and two corrections

Date: 2026-12-23. Taken after Part A's measurements and the first run of
Part B, at commit `222a64e` on the working branch.

1. **A run added.** `decisions/0032`, item 5, states a cost of the refusal
   before any run: a member that acknowledges nothing has its dealing
   revealed by every honest dealer, is marked, and makes the round refused,
   so a reshare must leave it out. None of item 7's runs showed it. One run
   was added to show it, at committees of 4 and 7: one member acknowledges
   nothing and its log never arrives, and the retry reshares to the
   committee without it. It changes no test of what would show Phase 8
   wrong and no run of item 7. Part B was run again at `f023f74`, with this
   run added; every run of item 7 gave the same figures as at `222a64e`,
   since the harness is deterministic from its seeds.
2. **The controls of the altered-answer trials.** The driver's comment and
   `ext/README.md` said an honest answer every hundredth trial. The driver
   places one where the trial number matches the thread's number modulo
   100, with the trials strided over four threads: one in 25, 400 a suite.
   The results state 400, which is what ran; the comment and the README now
   say so. The trials themselves are unchanged.
3. **Where Part B stops short of the plan's words.** The plan asked for the
   count "in the issuer daemon, after each round". The daemon replays a
   committee's history without a network, so every acknowledgement is in
   time there; the count runs inside each round of that replay, before any
   member finalizes, and a refused round stops the replay with the marked
   players named. Delays exist only in the harness.
