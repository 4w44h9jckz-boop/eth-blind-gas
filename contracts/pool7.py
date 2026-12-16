#!/usr/bin/env python3
"""R4's oblivious PRF by Pool's own benchmark.

Used by contracts/measure7.py, which runs everything Phase 7 records.

Pool's benchmark, `oprf`, is built by ext/setup.sh from
github.com/tremblaythibaultl/ot-pq-oprf at 80e2e39 on libOTe e05696d (CMake
Release, -O3 -DNDEBUG, with IKNP, KKRT, Silent OT and MR-Kyber enabled),
unchanged. measure7.py runs it once and gives its log to `record`, which
returns the body of results/phase-7/pool.json: the log unchanged, its figures
parsed, and for each set Pool's figures beside those of the R4 driver
(ext/r4), which runs the same PRF inside a purchase.

What the benchmark measures, as main.cpp at that commit states:
- one evaluation is one row of Pool's PRF: an output in Z_p with p = 2^8,
  so a 128-bit mask takes 16 rows (the paper's delta);
- the online bytes it prints are a formula, (n lg q + lg Delta + Delta lg p)
  / 8 = 739.5, rounded down, not bytes counted on a channel; the paper adds
  256 bits of session values per 128-bit output;
- the preprocessing bytes are counted on its sockets. Client is phase one
  sender plus phase two receiver, server the reverse. The variant Pool's
  paper quotes is "Silent OT (n OTs)", for tau = 2^16 rows;
- its check of each output against the PRF computed in the clear is an
  assert, which -DNDEBUG removes: the outputs were not checked. The R4
  driver checks every row it serves.
"""
import re
import sys

POOL = {
    "code": "github.com/tremblaythibaultl/ot-pq-oprf at 80e2e396e5fa883bd34f4b8262149f1a8d5108f0, main.cpp; MIT",
    "libote": "github.com/osu-crypto/libOTe at e05696d14ec617debdec7aa7750c75d0fd89d34c, with ENABLE_IKNP, "
              "ENABLE_KKRT, ENABLE_SILENTOT and ENABLE_MR_KYBER",
    "build": "ext/setup.sh: CMake Release (-O3 -DNDEBUG)",
    "parameters_in_main_cpp": {"n": 482, "lg_q": 12, "lg_p": 8, "delta": 16, "tau": 1 << 16, "kappa": 6144,
                               "num_rounds": 10},
}
N, LG_Q, LG_P, LG_DELTA, DELTA, TAU = 482, 12, 8, 4, 16, 1 << 16
ROWS_PER_MASK = 128 // LG_P
SESSION_BITS_PER_MASK = 256
# Pool's paper, abstract and Table 3, read 2026-12-16 from opencryptology.org/2025/1816.pdf.
QUOTED_ONLINE_BYTES = 11900

SENT = re.compile(r"^(phase (?:one|two) [a-z ]+?) (?:in (\d+)ms, )?sent (\d+) bytes and received (\d+)")
RESULT = re.compile(r"^Result: (\d+) computed in (\d+)\D+s for the client and (\d+)\D+s for the server "
                    r"with communication complexity (\d+)B")


def parse(lines):
    sections, current, results = {}, None, []
    for line in lines:
        if line.startswith("Benchmarking for ") or line.startswith("Computing preprocessing"):
            current = line.rstrip(".").removeprefix("Benchmarking for ")
            current = f"{len(sections)}: {current}"
            sections[current] = {}
        m = SENT.match(line)
        if m:
            sections[current][m.group(1)] = {"ms": int(m.group(2)) if m.group(2) else None,
                                             "sent": int(m.group(3)), "received": int(m.group(4))}
        m = RESULT.match(line)
        if m:
            results.append({"z": int(m.group(1)), "client_us": int(m.group(2)), "server_us": int(m.group(3)),
                            "bytes_as_printed": int(m.group(4))})
        if line.startswith("Extension took"):
            sections[current]["extension_ms"] = int(line.split()[2].removesuffix("ms"))
    return sections, results


def find(sections, title_part):
    hits = [v for k, v in sections.items() if title_part in k]
    assert len(hits) >= 1, title_part
    return hits[0]


def record(lines, rows, r4_runs):
    """The output of results/phase-7/pool.json: `rows` maps a set to its measured R1, R2 and R4-PIR costs,
    `r4_runs` to the R4 driver's report with one PRF key for all trees."""
    sections, results = parse(lines)
    assert len(results) == 10

    row_bits = N * LG_Q + LG_DELTA + DELTA * LG_P
    assert all(r["bytes_as_printed"] == row_bits // 8 for r in results)
    mask_bytes = (SESSION_BITS_PER_MASK + ROWS_PER_MASK * row_bits) // 8

    one = find(sections, "Silent OT (n OTs)")
    two = find(sections, "phase two of preprocessing with Silent OT")
    client_sent = one["phase one silent ot sender"]["sent"] + two["phase two silent ot receiver"]["sent"]
    server_sent = one["phase one silent ot receiver"]["sent"] + two["phase two silent ot sender"]["sent"]
    assert client_sent == one["phase one silent ot receiver"]["received"] + two["phase two silent ot sender"]["received"]
    preprocessing = {
        "variant": "Silent OT (n OTs), the one Pool's paper quotes in its Table 2",
        "rows_covered": TAU,
        "masks_of_128_bits_covered": TAU // ROWS_PER_MASK,
        "client_sent_bytes": client_sent,
        "server_sent_bytes": server_sent,
        "bytes": client_sent + server_sent,
        "ms_as_printed": {"phase_one_each_side": one["phase one silent ot sender"]["ms"],
                          "phase_one_extension_both_sides": one.get("extension_ms"),
                          "phase_two_receiver_client": two["phase two silent ot receiver"]["ms"],
                          "phase_two_sender_server": two["phase two silent ot sender"]["ms"]},
        "per": "one buyer and one PRF key: the server's correction bits are its key XOR the choice bits of "
               "phase one, so one preprocessing cannot serve two keys without showing their XOR",
    }

    client_us = sum(r["client_us"] for r in results) / len(results)
    server_us = sum(r["server_us"] for r in results) / len(results)

    sets = {}
    for name, s in rows.items():
        k = int(name.split("-")[1][1:])
        oprf = k * mask_bytes
        d = r4_runs[name]["driver"]["online"]
        sets[name] = {
            "k": k,
            "oprf_bytes_per_ticket_by_pools_formula": oprf,
            "oprf_bytes_per_ticket_as_quoted": k * QUOTED_ONLINE_BYTES,
            "oprf_bytes_per_ticket_counted_by_the_r4_driver": d["client_sent"] + d["server_sent"],
            "oprf_client_s_per_ticket": round(k * ROWS_PER_MASK * client_us / 1e6, 6),
            "oprf_server_s_per_ticket": round(k * ROWS_PER_MASK * server_us / 1e6, 6),
            "oprf_client_s_per_ticket_in_the_r4_driver": d["client_s"],
            "oprf_server_s_per_ticket_in_the_r4_driver": d["server_s"],
            "preprocessing_bytes_per_buyer_and_key": {
                "one_prf_key_for_all_trees": preprocessing["bytes"],
                "tickets_one_preprocessing_covers": preprocessing["masks_of_128_bits_covered"] // k,
                "one_prf_key_per_tree_for_comparison": k * preprocessing["bytes"],
            },
            "r4_pir_bytes_per_ticket": s["r4_pir"]["bytes_per_ticket"],
            "r1_bytes_per_ticket": s["r1"]["bytes_per_ticket"],
            "r2_bytes_per_ticket": s["r2"]["bytes_per_ticket"],
        }

    return {
        "claim": "R4's oblivious PRF cost, by Pool's own benchmark, beside the R4 driver's counted bytes",
        "rows_per_128_bit_mask": ROWS_PER_MASK,
        "online_bits_per_row": row_bits,
        "online_bytes_per_128_bit_mask": mask_bytes,
        "online_bytes_per_128_bit_mask_as_quoted": QUOTED_ONLINE_BYTES,
        "online_bytes_measured": False,
        "online_client_us_per_row_mean": client_us,
        "online_server_us_per_row_mean": server_us,
        "outputs_checked": False,
        "preprocessing": preprocessing,
        "sets": sets,
        "parsed": {"sections": sections, "results": results},
        "log": lines,
        "notes": [
            "the online bytes are Pool's formula, as its code prints them and its paper states them, with the "
            "paper's 256 bits of session values per 128-bit output; they were not counted on a channel. The R4 "
            "driver counts them on its socket, in results/phase-7/r4.json",
            "the online times are measured, one row at a time, both parties in one process; a 128-bit mask is "
            "16 rows, so its times are 16 times a row's",
            "the outputs were not checked: main.cpp checks each against the PRF computed in the clear with an "
            "assert, which the Release build's -DNDEBUG removes",
            "the preprocessing serves one buyer and one PRF key, for up to 2^16 rows, 4,096 masks; with one PRF "
            "key for all trees, as decisions/0029 on the branch plan chose, a buyer needs one for each issuer "
            "key, which covers 4,096 / k tickets; with a key per tree it would need k",
            "a row is 8 bits of output; a buyer who spends 16 - u rows on each of several inputs and guesses the "
            "other 8u bits against the leaf hashes gets more leaves than it paid for; "
            "docs/spec/10-hash-ticket.md, section 5, bounds what that costs the forgery bound",
        ],
    }


if __name__ == "__main__":
    sys.exit("run contracts/measure7.py, which uses this module")
