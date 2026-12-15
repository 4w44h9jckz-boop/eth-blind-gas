# Results

Every measured number, one JSON file per measurement, under the phase that
made it. Each file names the date, the commit the code was at, the command,
the input, and the toolchain, and holds the program's output unchanged.
A result that shows a claim of the plan wrong is recorded as plainly as one
that confirms it. The plan is `PLAN.md` on the branch `plan`, which is never
merged into `main`.

## Phase 1

The claims and what would show them wrong are in the plan's Phase 1, written
before these runs.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-1/cross-implementation.json` | the Rust and TypeScript implementations produce the same vectors, accept each other's, and refuse every refusal vector | no disagreement: TypeScript rebuilds every Rust vector byte for byte and refuses each refusal case with the same code; Rust accepts every ticket TypeScript made under a key it dealt itself |
| `phase-1/uniformity.json` | a request does not depend on the message inside it | not told apart: 384 tests on 20,000 requests for each of two fixed messages, smallest p-value 0.0061, Bonferroni-adjusted 1.0 against a threshold of 0.001. The control, blinding factors from 1 to 16 only, was told apart (adjusted p-value 0) |
| `phase-1/over-issuance.json` | a buyer gets exactly one ticket per purchase, whoever answered | holds under the record rule the specification requires: exactly the tickets paid for in all four runs. Issuers that count their own answers instead give $n / t$ times as many: 4 for 3, 7 for 5, 10 for 7, 40 for 30 |

The uniformity test can only show a gross dependence, such as a request that
leaks a bit of its message or a blinding factor drawn from a small set, which
the control shows it detects. It cannot prove blindness, which rests on the
argument in `docs/spec/02-schemes.md`, section 4.1, and, for a derived $r$,
on `docs/spec/01-ticket.md`, section 3.1.
