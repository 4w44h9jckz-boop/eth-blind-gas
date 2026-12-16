#!/usr/bin/env python3
"""Records one run of YPIR+SP's own benchmark as R3's cost at q8-k32-a12.

YPIR is not run from here. Its benchmark was built from
github.com/menonsamir/ypir at a73e550 (spiral-rs 6929441, as its lock file
pins it) with nightly-2024-02-07 and RUSTFLAGS="-C target-cpu=native", and
run once, by hand, as COMMAND says. This script reads that run's report and
results/phase-7/retrievals.json, and writes results/phase-7/ypir.json: the
report unchanged, and R3's cost per ticket at q8-k32-a12 from it and from
R1's measured oblivious transfers.

The run's database is 658 records of 28,672 bits, as YPIR's README says to
size a database of N items of B bits (N * B / 28672): the set's table is
2^17 entries of 144 bits. YPIR+SP pads its rows to 2^(11 + nu_1), with
nu_1 = 0 for up to 2,048 records, so the run's costs are those of any table
up to 2,048 records, 7.3 MB, and of this set's table in particular.

Run from anywhere: python3 contracts/ypir7.py REPORT.json
"""
import datetime
import json
import math
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results", "phase-7")

SET = "q8-k32-a12"
RECORD_BITS = 28672
RECORDS = 658
COMMAND = ("timeout 900 ./ypir-target/release/run 658 28672 1 3 --is-simplepir "
           "ypir-runs/q8-k32-a12.json")
RUN_DATE = "2026-12-16"
YPIR = {
    "code": "github.com/menonsamir/ypir at a73e550a469605c2fa23945a4d96c20fb2f4a839, with spiral-rs at "
            "6929441c6551769b7d099d3af3df347cde3bae7b as its Cargo.lock pins it; MIT",
    "build": "cargo +nightly-2024-02-07 build --release, RUSTFLAGS=\"-C target-cpu=native\"",
    "rustc": "rustc 1.78.0-nightly (256b6fb19 2024-02-06)",
    "arguments": "num_items 658, item_size_bits 28672, num_clients 1, trials 3 (after one warm-up), "
                 "--is-simplepir (YPIR+SP)",
    "database": "random, as YPIR's benchmark makes it; its cost does not depend on the contents",
}


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, text=True, capture_output=True, check=True).stdout.strip()


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: ypir7.py REPORT.json")
    with open(sys.argv[1]) as f:
        report = json.load(f)
    with open(os.path.join(OUT, "retrievals.json")) as f:
        retrievals = json.load(f)
    s = retrievals["output"]["sets"][SET]
    k = int(SET.split("-")[1][1:])
    a = int(SET.split("-")[2][1:])
    assert s["sigma_bytes"] == k * (a + 1) * 18
    table_bits = s["table_bytes"] * 8
    needed = math.ceil(table_bits / RECORD_BITS)
    assert needed <= 2048 and RECORDS <= 2048, "the padded size differs"
    r1 = {part["part"]: part["bytes"] for part in s["r1"]["parts"]}

    on, off = report["online"], report["offline"]
    up = r1["ot_up"] + k * on["uploadBytes"]
    down = r1["ot_down"] + k * on["downloadBytes"]
    issuer = s["r1"]["issuer_s_per_ticket"] + off["serverTimeMs"] / 1000 + k * on["serverTimeMs"] / 1000
    buyer = s["r1"]["buyer_s_per_ticket"] + k * (on["clientQueryGenTimeMs"] + on["clientDecodeTimeMs"]) / 1000
    r3 = {
        "measured": "yes: YPIR's own benchmark, run once on this machine, and R1's transfers as measured in "
                    "retrievals.json",
        "up_bytes_per_ticket": up,
        "down_bytes_per_ticket": down,
        "bytes_per_ticket": up + down,
        "down_bytes_per_key": s["r3"]["down_bytes_per_key"],
        "issuer_s_per_ticket": round(issuer, 4),
        "buyer_s_per_ticket": round(buyer, 4),
        "round_trips_per_ticket": 1,
        "parts": [
            {"part": "ot_up", "bytes": r1["ot_up"]},
            {"part": "ypir_queries_up", "bytes": k * on["uploadBytes"]},
            {"part": "ot_down", "bytes": r1["ot_down"]},
            {"part": "ypir_answers_down", "bytes": k * on["downloadBytes"]},
        ],
        "issuer_time_parts_s": {
            "r1_masks_and_transfers": s["r1"]["issuer_s_per_ticket"],
            "ypir_offline_once_per_table": off["serverTimeMs"] / 1000,
            "ypir_online_k_queries": k * on["serverTimeMs"] / 1000,
        },
        "post_quantum": "yes (OT, masks, YPIR)",
    }
    model = s["r3"]
    out = {
        "claim": "R3's cost at one set, measured, in place of the figures modelled from YPIR's paper",
        "set": SET,
        "k": k,
        "records": RECORDS,
        "records_the_table_needs": needed,
        "record_bits": RECORD_BITS,
        "rows_after_padding": 2048,
        "ypir_report": report,
        "r3": r3,
        "beside": {
            "r3_modelled_bytes_per_ticket": model["bytes_per_ticket"],
            "r3_modelled_issuer_s_per_ticket": model["issuer_s_per_ticket_modelled"],
            "r1_bytes_per_ticket": s["r1"]["bytes_per_ticket"],
            "r2_bytes_per_ticket": s["r2"]["bytes_per_ticket"],
            "r4_pir_bytes_per_ticket": s["r4_pir"]["bytes_per_ticket"],
        },
        "fewer_bytes_than_r1": up + down < s["r1"]["bytes_per_ticket"],
        "notes": [
            "a ticket is k = 32 YPIR+SP queries to one table, one per tree; the table is masked afresh for each "
            "purchase, as in R1 and R2, so YPIR's offline step, which needs no message from the buyer, runs once "
            "per ticket",
            "YPIR+SP serves one client per run (its README and run.rs), so the k queries are counted as k single "
            "queries; batching them was not measured",
            "only this set was run: running YPIR was allowed for this one command; the other sets keep the "
            "figures modelled from its paper in retrievals.json",
            "times are YPIR's own: the server's online time averaged over 3 trials after a warm-up, and the "
            "client's query generation; the run used one process with no network",
        ],
    }
    dirty = git("status", "--porcelain", "--", ".", ":!results") != ""
    body = {
        "phase": 7,
        "date": datetime.date.today().isoformat(),
        "commit": git("rev-parse", "HEAD"),
        "uncommitted_changes": dirty,
        "command": "python3 contracts/ypir7.py REPORT.json, where REPORT.json was written on " + RUN_DATE
                   + " by: " + COMMAND,
        "input": "YPIR's report of that run; results/phase-7/retrievals.json for R1's transfers and the set's "
                 "table",
        "toolchain": {
            "ypir": YPIR,
            "machine": f"{os.cpu_count()} threads, " + subprocess.run(
                ["sh", "-c", "grep -m1 'model name' /proc/cpuinfo"], text=True, capture_output=True
            ).stdout.strip(),
        },
        "output": out,
    }
    path = os.path.join(OUT, "ypir.json")
    with open(path, "w") as f:
        json.dump(body, f, indent=2)
        f.write("\n")
    print(json.dumps({"r3": r3, "beside": out["beside"], "fewer_bytes_than_r1": out["fewer_bytes_than_r1"]},
                     indent=1))


if __name__ == "__main__":
    main()
