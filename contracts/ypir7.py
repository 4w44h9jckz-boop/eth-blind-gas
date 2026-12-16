#!/usr/bin/env python3
"""R3 by YPIR+SP's own benchmark, run at each set's table size.

Used by contracts/measure7.py, which runs everything Phase 7 records.

YPIR's benchmark, `run`, is built by ext/setup.sh from
github.com/menonsamir/ypir at a73e550 (spiral-rs 6929441, as its lock file
pins it), with the toolchain and flags the checkout pins: nightly-2024-02-07
and -C target-cpu=native. `run_all` runs it once for each set, on a database
of the set's table size; `r3_cost` turns a run's report and R1's measured
oblivious transfers into R3's cost per ticket; `record` gives the body of
results/phase-7/ypir.json.

A database of N items of B bits is run, as YPIR's README says, as
ceil(N * B / 28672) records of 28,672 bits. A set's table is k * 2^a entries
of 144 bits. YPIR+SP pads its rows to the next power of two, at least 2,048,
so a run's costs are those of the padded size.
"""
import json
import math
import os
import subprocess
import sys

RECORD_BITS = 28672
TRIALS = 3
YPIR = {
    "code": "github.com/menonsamir/ypir at a73e550a469605c2fa23945a4d96c20fb2f4a839, with spiral-rs at "
            "6929441c6551769b7d099d3af3df347cde3bae7b as its Cargo.lock pins it; MIT",
    "build": "ext/setup.sh: cargo build --release --locked --bin run, with the checkout's rust-toolchain.toml "
             "(nightly-2024-02-07) and .cargo/config.toml (-C target-cpu=native)",
    "rustc": "rustc 1.78.0-nightly (256b6fb19 2024-02-06)",
    "arguments": "RECORDS 28672 1 3 --is-simplepir REPORT: num_items, item_size_bits, num_clients 1, "
                 "trials 3 after one warm-up, YPIR+SP",
    "database": "random, as YPIR's benchmark makes it; its cost does not depend on the contents",
}


def records_for(s):
    return math.ceil(s["table_bytes"] * 8 / RECORD_BITS)


def run_all(binary, sets, workdir):
    """Runs the benchmark for each set; `sets` maps a name to {"table_bytes": ...}."""
    os.makedirs(workdir, exist_ok=True)
    reports, commands = {}, {}
    for name, s in sets.items():
        path = os.path.join(workdir, name + ".json")
        cmd = [binary, str(records_for(s)), str(RECORD_BITS), "1", str(TRIALS), "--is-simplepir", path]
        print("+", " ".join(cmd), file=sys.stderr)
        subprocess.run(cmd, check=True, capture_output=True, timeout=3600)
        with open(path) as f:
            reports[name] = json.load(f)
        commands[name] = " ".join(["ypir-run"] + cmd[1:-1] + [name + ".json"])
    return reports, commands


def r3_cost(name, s, report):
    """R3's cost at set `name`: `s` holds the set's table_bytes and sigma_bytes, and the measured costs of R1,
    R2 and R4-PIR, and R3 as modelled from YPIR's paper."""
    k = int(name.split("-")[1][1:])
    a = int(name.split("-")[2][1:])
    assert s["sigma_bytes"] == k * (a + 1) * 18
    r1 = {part["part"]: part["bytes"] for part in s["r1"]["parts"]}
    on, off = report["online"], report["offline"]
    up = r1["ot_up"] + k * on["uploadBytes"]
    down = r1["ot_down"] + k * on["downloadBytes"]
    issuer = s["r1"]["issuer_s_per_ticket"] + off["serverTimeMs"] / 1000 + k * on["serverTimeMs"] / 1000
    buyer = s["r1"]["buyer_s_per_ticket"] + k * (on["clientQueryGenTimeMs"] + on["clientDecodeTimeMs"]) / 1000
    records = records_for(s)
    return {
        "k": k,
        "records": records,
        "rows_after_padding": max(2048, 1 << math.ceil(math.log2(records))),
        "up_bytes_per_ticket": up,
        "down_bytes_per_ticket": down,
        "bytes_per_ticket": up + down,
        "down_bytes_per_key": s["table_bytes"],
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
        "beside": {
            "r3_modelled_from_the_paper_bytes_per_ticket": s["r3_modelled"]["bytes_per_ticket"],
            "r1_bytes_per_ticket": s["r1"]["bytes_per_ticket"],
            "r2_bytes_per_ticket": s["r2"]["bytes_per_ticket"],
            "r4_pir_bytes_per_ticket": s["r4_pir"]["bytes_per_ticket"],
        },
        "fewer_bytes_than_r1": up + down < s["r1"]["bytes_per_ticket"],
        "fewer_bytes_than_r2": up + down < s["r2"]["bytes_per_ticket"],
    }


def record(sets, reports, commands):
    """The output of results/phase-7/ypir.json."""
    out_sets = {name: dict(r3_cost(name, sets[name], reports[name]), ypir_command=commands[name],
                           ypir_report=reports[name])
                for name in sets if name in reports}
    return {
        "claim": "R3's cost at each set, measured by YPIR's own benchmark",
        "record_bits": RECORD_BITS,
        "sets": out_sets,
        "fewer_bytes_than_r1_at": [n for n, s in out_sets.items() if s["fewer_bytes_than_r1"]],
        "fewer_bytes_than_r2_at": [n for n, s in out_sets.items() if s["fewer_bytes_than_r2"]],
        "notes": [
            "a ticket is k YPIR+SP queries to one table, one per tree; the table is masked afresh for each "
            "purchase, as in R1 and R2, so YPIR's offline step, which needs no message from the buyer, runs once "
            "per ticket",
            "YPIR+SP serves one client per run (its README and run.rs), so the k queries are counted as k single "
            "queries; batching them was not measured",
            "times are YPIR's own: the server's online time averaged over 3 trials after a warm-up, and the "
            "client's query generation; each run used one process with no network",
        ],
    }


if __name__ == "__main__":
    sys.exit("run contracts/measure7.py, which uses this module")
