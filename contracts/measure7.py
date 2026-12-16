#!/usr/bin/env python3
"""Runs Phase 7's measurements and writes results/phase-7/.

1. builds target/release/ticket-hash;
2. runs `forge test --match-contract HashMeasureTest --isolate`, which writes
   target/phase-7/gas.json;
3. starts `anvil --hardfork prague`, runs script/Phase7.s.sol:Phase7 with
   --broadcast, reads the receipts and the accounts' state, and stops anvil;
4. runs `ticket-hash measure`, `view` (and its control) and `forge`;
5. writes one JSON file per measurement under results/phase-7/, each naming
   the date, the commit, the command, the input and the toolchain.

Numbers that were not measured here, Pool's and YPIR's, are written as
quoted, with their source and the date read.

Local chains only: the script refuses any chain id but anvil's 31337.
Run from anywhere: python3 contracts/measure7.py [--reuse-measure]
"""
import datetime
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RAW = os.path.join(ROOT, "target", "phase-7")
OUT = os.path.join(ROOT, "results", "phase-7")
TOOL = os.path.join(ROOT, "target", "release", "ticket-hash")
PORT = "8547"
RPC = f"http://127.0.0.1:{PORT}"
READ = "2026-12-16"

# Quoted, not measured here.
LEANSPHINCS = {
    "source": "4w44h9jckz-boop/lean-sphincs at 164608f, README.md, read " + READ,
    "construction": "FORS k=16, a=10, hypertree h=18+5+5, WOTS+C v=36, w=16",
    "signature_bytes": 5646,
    "public_key_bytes": 36,
    "evm_execution_gas_at_most": 82109,
    "keccak_calls": 812,
    "evm_calldata_gas_floor_as_stated": 390040,
    "status_as_stated": "Under audit",
}
POOL = {
    "source": "Davidson, Deo and Tremblay Thibault, Pool, ACM CCS 2025, ePrint 2025/1816: abstract, Table 2 and "
              "Table 3, section 'Number of Rounds'; read " + READ + " from opencryptology.org/2025/1816.pdf",
    "code": "github.com/tremblaythibaultl/ot-pq-oprf at 80e2e396e5fa883bd34f4b8262149f1a8d5108f0 (built here; "
            "its benchmark was not run: the run awaits the owner)",
    "parameters": "lambda = 128, (n, p, q) = (482, 2^8, 2^12)",
    "online_bytes_per_128_bit_evaluation": 11900,
    "online_rounds": "two messages, client then server, once preprocessing is done",
    "preprocessing_bytes_per_party_single_evaluation_silent_ot": "792 kB",
    "preprocessing_bytes_per_party_2_13_evaluations_silent_ot": "813 kB client, 879 kB server",
    "security": "semi-honest client and server; the paper's own statement. A client that deviates is not covered",
    "post_quantum": "yes: LWR, with base OTs from Kyber (MR-Kyber in libOTe)",
}
YPIR = {
    "source": "Menon and Wu, YPIR, USENIX Security 2024, ePrint 2024/270, Table 7 (YPIR+SP, 2^15 records of "
              "32 KB, 1 GB); read " + READ + " from opencryptology.org/2024/270.pdf",
    "code": "github.com/menonsamir/ypir at a73e550 with spiral-rs 6929441 (built here with nightly-2024-02-07 and "
            "-C target-cpu=native; its benchmark was not run: the run awaits the owner)",
    "upload_bytes_per_record": 686000,
    "download_bytes_per_record": 120000,
    "server_ms_per_query": 415,
    "preprocessing_mb_per_s": 63,
    "hardware_as_stated": "AWS r6i.16xlarge",
    "post_quantum": "yes: LWE and RLWE",
}


def run(cmd, cwd=HERE, capture=True):
    print("+", " ".join(cmd), file=sys.stderr)
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=capture)
    if r.returncode != 0:
        if capture:
            sys.stderr.write(r.stdout[-4000:] + r.stderr[-4000:])
        sys.exit(f"failed: {' '.join(cmd)}")
    return r.stdout.strip() if capture else ""


def first_line(cmd):
    return run(cmd).splitlines()[0]


def raw(name):
    with open(os.path.join(RAW, name)) as f:
        return json.load(f)


def write(name, body):
    path = os.path.join(OUT, name)
    with open(path, "w") as f:
        json.dump(body, f, indent=2, sort_keys=False)
        f.write("\n")
    print("wrote", os.path.relpath(path, ROOT), file=sys.stderr)


def cast_call(to, sig, *args):
    return run(["cast", "call", to, sig, *args, "--rpc-url", RPC]).split()[0]


def tool_json(args, name):
    out = run([TOOL, *args], cwd=ROOT)
    with open(os.path.join(RAW, name), "w") as f:
        f.write(out + "\n")
    return json.loads(out)


def calldata_gas(n, zeros):
    """EIP-2028's price, and EIP-7623's floor, for n bytes of which `zeros` are zero."""
    nonzero = n - zeros
    return {"eip_2028": 4 * zeros + 16 * nonzero, "eip_7623_floor": 10 * (zeros + 4 * nonzero)}


def main():
    reuse = "--reuse-measure" in sys.argv
    commit = run(["git", "rev-parse", "HEAD"], cwd=ROOT)
    dirty = run(["git", "status", "--porcelain", "--", ".", ":!results"], cwd=ROOT) != ""
    date = datetime.date.today().isoformat()
    toolchain = {
        "solc": "0.8.28 (foundry.toml: via_ir, optimizer_runs 1000000, evm_version prague)",
        "forge": first_line(["forge", "--version"]),
        "anvil": first_line(["anvil", "--version"]),
        "rustc": first_line(["rustc", "--version"]),
        "entry_point": "eth-infinitism/account-abstraction v0.9.0 b36a1ed52ae00da6f8a4c8d50181e2877e4fa410",
        "machine": f"{os.cpu_count()} threads, " + first_line(["sh", "-c", "grep -m1 'model name' /proc/cpuinfo"]),
    }
    run(["cargo", "build", "--release", "--locked", "-p", "ticket-hash"], cwd=ROOT)
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)

    def head(command, inp):
        return {"phase": 7, "date": date, "commit": commit, "uncommitted_changes": dirty,
                "command": command, "input": inp, "toolchain": toolchain}

    # --- gas, per set, under forge test --isolate ----------------------------
    test_cmd = ["forge", "test", "--match-contract", "HashMeasureTest", "--isolate"]
    run(test_cmd)
    gas = raw("gas.json")

    # --- the spend on anvil ----------------------------------------------------
    anvil = subprocess.Popen(["anvil", "--hardfork", "prague", "--port", PORT, "--silent"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if subprocess.run(["cast", "block-number", "--rpc-url", RPC], capture_output=True).returncode == 0:
                break
            time.sleep(0.2)
        script = ["forge", "script", "--rpc-url", RPC, "--broadcast", "--slow", "--gas-estimate-multiplier", "300",
                  "script/Phase7.s.sol:Phase7"]
        run(script)
        bdir = os.path.join(HERE, "broadcast", "Phase7.s.sol", "31337")
        shutil.copy(os.path.join(bdir, "run-latest.json"), os.path.join(RAW, "anvil-phase7.json"))
        state = raw("anvil-state.json")
        ep, pm, acct = state["entry_point"], state["paymaster"], state["account"]
        after = {
            "paymaster_spent_kappa": cast_call(pm, "spent(address)(bool)", state["kappa"]),
            "paymaster_unspent_key_of_the_same_pay": cast_call(pm, "unspentKey(bytes)(address)", state["pay"]),
            "paymaster_redeemed": int(cast_call(pm, "redeemed()(uint256)")),
            "account_ether_wei": int(run(["cast", "balance", acct, "--rpc-url", RPC])),
            "account_entry_point_deposit_wei": int(cast_call(ep, "balanceOf(address)(uint256)", acct)),
            "account_code": run(["cast", "code", acct, "--rpc-url", RPC]),
        }
    finally:
        anvil.terminate()
        anvil.wait()
    with open(os.path.join(RAW, "anvil-phase7.json")) as f:
        d = json.load(f)
    by_hash = {r["transactionHash"]: r for r in d["receipts"]}
    txs = []
    for t in d["transactions"]:
        r = by_hash[t["hash"]]
        name = t.get("function") or ("deploy " + (t.get("contractName") or "?"))
        txs.append({"call": name.split("(")[0], "type": int(r["type"], 16), "gas_used": int(r["gasUsed"], 16),
                    "status": int(r["status"], 16),
                    "calldata_bytes": (len(t["transaction"].get("input", "0x")) - 2) // 2})
    assert all(x["status"] == 1 for x in txs), "a transaction failed"
    handle = [x for x in txs if x["call"] == "handleOps"]
    assert len(handle) == 1 and handle[0]["type"] == 4, "the spend did not carry its EIP-7702 authorization"

    # --- the retrievals, the view and the forgery experiment -------------------
    if reuse and os.path.exists(os.path.join(RAW, "measure.json")):
        measure = raw("measure.json")
    else:
        measure = tool_json(["measure"], "measure.json")
    view = tool_json(["view", "5000", "1"], "view.json")
    control = tool_json(["view", "1000", "2", "leak"], "view-control.json")
    forge = tool_json(["forge", "400", "100000", "1"], "forge.json")

    # --- write -----------------------------------------------------------------
    measure7 = "python3 contracts/measure7.py"
    sets = {s["set"]: s for s in measure["sets"]}

    rows = {}
    for name, g in gas.items():
        s = sets[name]
        rows[name] = {
            "params": s["params"],
            "security_bits": s["security_bits"],
            "sigma_bytes": g["sigma_bytes"],
            "pay_bytes": g["pay_bytes"],
            "check_execution_gas": g["check_execution_gas"],
            "check_keccak_calls": s["check_keccak_calls"],
            "validation_least_limit_key_mode": g["validation_least_limit_key_mode"],
            "operation_actual_gas_tight_limit": g["operation_actual_gas_tight_limit"],
            "paymaster_and_data_bytes": g["paymaster_and_data_bytes"],
            "paymaster_and_data_calldata_gas": calldata_gas(g["paymaster_and_data_bytes"],
                                                            g["paymaster_and_data_zero_bytes"]),
            "check_fits_frames_draft_max_verify_gas_100000": g["check_execution_gas"] < 100000,
            "validation_fits_erc7562_500000": g["validation_least_limit_key_mode"] < 500000,
        }
    fits = [n for n, r in rows.items() if r["validation_fits_erc7562_500000"]
            and r["check_fits_frames_draft_max_verify_gas_100000"]]
    write("gas.json", {
        **head(measure7 + " (runs: cd contracts && " + " ".join(test_cmd) + ")",
               "one key per set from `ticket-hash key SET keccak256(\"eth-blind-gas: phase 7 gas key\")`; one "
               "key-mode ticket per set opened by the issuer (`ticket-hash sign`), since sigma is the same however "
               "the leaves were fetched; operations with verification and call gas limits of 100,000, "
               "preVerificationGas 50,000, postOp limit 80,000, maxFeePerGas 10 gwei"),
        "output": {
            "claim": "the 0x05 check fits ERC-7562's MAX_VERIFICATION_GAS of 500,000 and the frames payer's VERIFY "
                     "budget at some parameter set with q >= 2^8",
            "would_show_it_wrong": "at every parameter set with q >= 2^8, the check exceeds ERC-7562's "
                                   "MAX_VERIFICATION_GAS of 500,000, or the frames payer's VERIFY budget",
            "verdict": "holds at " + ", ".join(sorted(fits)) if fits else "shown wrong",
            "sets": rows,
            "beside": {
                "scheme_0x01_bls": {
                    "source": "results/phase-2/gas.json",
                    "check_execution_gas": 122992,
                    "validation_least_limit_key_mode": 186329,
                    "pay_bytes": 181,
                },
                "leansphincs": LEANSPHINCS,
            },
            "notes": [
                "execution gas is measured inside the call with gasleft() under forge test --isolate and excludes "
                "the transaction's intrinsic gas",
                "the least limit is the least paymasterVerificationGasLimit for which the operation succeeds, found "
                "by bisection; it includes the first writes of the redemption counter and of kappa's spent record",
                "the frames budget compared is the draft's MAX_VERIFY_GAS of 100,000 (docs/spec/05-route-frames.md, "
                "section 4) against the check alone: no 0x05 frames payer was built, and Phase 4's 0x01 prefix "
                "used 15,169 gas beyond its check (138,161 against 122,992)",
                "the check is compiled Solidity with an inline-assembly loop, about 270 gas per keccak call; "
                "leanSPHINCS's generated verifier states about 101 gas per call (82,109 for 812), so a verifier "
                "built the same way would cost less here; that was not built",
                "calldata gas is computed from the bytes of paymasterAndData: EIP-2028's 4 and 16 gas per zero and "
                "nonzero byte, and EIP-7623's floor of 10 gas per token, a zero byte being one token and a nonzero "
                "byte four",
            ],
        },
    })

    write("spend.json", {
        **head(measure7 + " (runs: forge script script/Phase7.s.sol:Phase7 --broadcast against anvil --hardfork "
               "prague)",
               f"set {state['set']}, key from keccak256(\"eth-blind-gas: phase 7 anvil key\"); the ticket's leaves "
               f"fetched by {state['retrieval'].upper()} (`ticket-hash issue`); D = 0.01 ether, f = 0.0001 ether, "
               "payer deposit 2 ether and stake 1 ether, put by a stand-in for the issuer contract "
               "(contracts/test/utils/HashHost.sol)"),
        "output": {
            "claim": "one 0x05 ticket, fetched by a private retrieval, is spent through the ERC-4337 paymaster on "
                     "anvil from a fresh EIP-7702 account that never held ether",
            "verdict": "holds" if after["paymaster_spent_kappa"] == "true" and after["paymaster_redeemed"] == 1
            and after["account_ether_wei"] == 0 and after["account_entry_point_deposit_wei"] > 0 else "shown wrong",
            "retrieval": state["retrieval"],
            "retrieval_up_bytes": state["retrieval_up_bytes"],
            "retrieval_down_bytes": state["retrieval_down_bytes"],
            "transactions": txs,
            "after": after,
            "notes": [
                "the retrieval with the fewest bytes per ticket is R4, whose oblivious PRF was not run here (its "
                "bytes are Pool's as quoted); the ticket spent was fetched by R2, the fewest among the retrievals "
                "run end to end here, at every set",
                "the payer was deployed by a stand-in that serves payerConfig and computes chi as TicketIssuer does "
                "with scheme 0x05; TicketIssuer itself registers scheme 0x01 only",
                "unspentKey returns zero for the same pay after the spend: kappa is recorded as spent",
            ],
        },
    })

    def r3(s):
        """R3 modelled: R1's oblivious transfers, then k records by YPIR+SP at the paper's stated sizes."""
        k = s["params"]["k"]
        parts = {p["part"]: p["bytes"] for p in s["r1"]["cost"]["parts"]}
        up = parts["ot_up"] + k * YPIR["upload_bytes_per_record"]
        down = parts["ot_down"] + k * YPIR["download_bytes_per_record"]
        return {
            "measured": False,
            "how": "R1's oblivious transfers (measured), then k records fetched by YPIR+SP at the sizes its paper "
                   "states for its smallest database, 1 GB; the tables here are 2.4 to 302 MB and the paper states "
                   "no sizes for them",
            "up_bytes_per_ticket": up,
            "down_bytes_per_ticket": down,
            "bytes_per_ticket": up + down,
            "down_bytes_per_key": s["table_bytes"],
            "issuer_s_per_ticket_modelled": round(s["table_bytes"] / (YPIR["preprocessing_mb_per_s"] * 1e6)
                                                  + k * YPIR["server_ms_per_query"] / 1000, 3),
            "round_trips_per_ticket": 1,
        }

    pq = {
        "oblivious_transfer": "yes: Masny and Rindal's OT over ML-KEM-768 (module-LWE), endemic security in the "
                              "random oracle model; written here, not audited",
        "masks": "yes: keccak256",
        "simplepir": "yes: LWE, n = 1024, q = 2^32 (crates/ticket-read)",
        "ypir": YPIR["post_quantum"],
        "pool_oprf": POOL["post_quantum"] + "; semi-honest only",
        "check": "yes: keccak256 alone",
        "binding_of_a_ticket_to_an_operation": "no: kappa signs with ECDSA over secp256k1, unchanged from 0x01",
    }
    table = {}
    for name, s in sets.items():
        r1c, r2c = s["r1"]["cost"], s["r2"]["cost"]
        table[name] = {
            "security_bits": s["security_bits"],
            "table_bytes": s["table_bytes"],
            "sigma_bytes": s["sigma_bytes"],
            "build_key_s": s["build_key_s"],
            "r1": {**r1c, "measured": True, "post_quantum": "yes (OT, masks)"},
            "r2": {**r2c, "measured": True, "layout": s["r2"]["layout"], "post_quantum": "yes (OT, masks, SimplePIR)"},
            "r3": {**r3(s), "post_quantum": "yes (OT, masks, YPIR)"},
            "r4_table": {
                "measured": "the table's construction is; the OPRF's bytes are Pool's as quoted",
                "bytes_per_ticket": s["r4"]["table_variant"]["bytes_per_ticket"],
                "down_bytes_per_key": s["r4"]["table_variant"]["down_bytes_per_key"],
                "issuer_s_per_key_table": s["r4"]["table_issuer_s_per_key"],
                "round_trips_per_ticket": 1,
                "post_quantum": "yes (Pool, masks), against a semi-honest buyer only",
            },
            "r4_pir": {
                "measured": "the PIR part is; the OPRF's bytes are Pool's as quoted",
                "bytes_per_ticket": s["r4"]["pir_variant"]["bytes_per_ticket"],
                "cost_without_oprf": s["r4"]["pir_variant"]["cost_without_oprf"],
                "layout": s["r4"]["pir_variant"]["layout"],
                "round_trips_per_ticket": 1,
                "post_quantum": "yes (Pool, masks, SimplePIR), against a semi-honest buyer only",
            },
            "paths": s["paths"],
        }
    fewer = {n: [r for r in ("r2", "r3", "r4_table", "r4_pir") if t[r]["bytes_per_ticket"] < t["r1"]["bytes_per_ticket"]]
             for n, t in table.items()}
    measured_fewer = {n: [r for r in v if r == "r2"] for n, v in fewer.items()}
    write("retrievals.json", {
        **head(measure7 + " (runs: target/release/ticket-hash measure)",
               "the six sets of crates/ticket-hash SETS; one key per set from the seed \"phase-7 measure\"; one "
               "purchase per retrieval on a fixed 106-byte message; SimplePIR layouts that minimise hint plus k "
               "queries and answers"),
        "output": {
            "claim": "at least one of R2 to R4 moves fewer bytes per ticket than R1 at some parameter set measured",
            "would_show_it_wrong": "none of R2 to R4 moves fewer bytes per ticket than R1, at any parameter set "
                                   "measured",
            "verdict": "holds: R2, measured end to end, moves fewer bytes per ticket than R1 at every set"
            if all(measured_fewer.values()) else
            ("holds at " + ", ".join(n for n, v in measured_fewer.items() if v) if any(measured_fewer.values())
             else "not shown by a measured retrieval"),
            "fewer_than_r1_per_ticket": fewer,
            "sets": table,
            "post_quantum": pq,
            "quoted": {"pool": POOL, "ypir": YPIR},
            "notes": [
                "bytes per ticket exclude what a buyer downloads once per key: the leaf hashes, the same size as "
                "the table, for every retrieval, and for R4 the public masked table or its hint",
                "R1 and R2 recover every leaf and check it against the published leaf hash; the sigma they give "
                "equals the issuer's own",
                "R3 is modelled, not measured: YPIR's benchmark was built at its pinned commit but not run",
                "R4's table and PIR are measured with keccak256 standing in for the oblivious PRF; the OPRF's "
                "online bytes are Pool's as quoted, k evaluations per ticket, one per tree, each tree under its "
                "own PRF key so that the issuer can count evaluations per tree",
                "Pool is secure against a semi-honest client only: a buyer that deviates could learn more of the "
                "PRF key than one output per evaluation, and so more leaves than it paid for",
                "times are wall-clock on this machine's threads; the issuer's time includes the oblivious "
                "transfers, the masking and, for R2, the hint and the answers",
            ],
        },
    })

    write("view.json", {
        **head(measure7 + " (runs: target/release/ticket-hash view 5000 1, and view 1000 2 leak as the control)",
               "k = 4, a = 8, q = 16; two fixed messages whose indices differ in every tree and in every bit of "
               "tree 0's index; 5,000 sessions for each; the family of tests and its threshold are Phase 1's"),
        "output": {
            "claim": view["claim"],
            "would_show_it_wrong": view["would_show_it_wrong"],
            "verdict": "not told apart" if not view["told_apart"] else "shown wrong",
            "run": view,
            "control": control,
            "control_told_apart": control["told_apart"],
            "notes": [
                "the view is everything the buyer sends in R2: its oblivious transfer messages and its PIR "
                "queries, which include all R1's buyer sends",
                "the control sends the PIR queries without SimplePIR's mask, and the same family tells it apart",
                "a test like this can only show a gross dependence; the argument is in "
                "docs/spec/10-hash-ticket.md, section 5",
            ],
        },
    })

    write("forge.json", {
        **head(measure7 + " (runs: target/release/ticket-hash forge 400 100000 1)",
               "k = 2, a = 6, q = 4: 400 buyers, each with a fresh key, q purchases by R1 whose indices are "
               "distinct in every tree, then 100,000 fresh random messages each"),
        "output": {
            "claim": forge["claim"],
            "would_show_it_wrong": forge["would_show_it_wrong"],
            "verdict": "holds" if not forge["shown_wrong"] else "shown wrong",
            "run": forge,
            "notes": [
                "the bound per digest query is (q/t)^k = 1/256 here; the buyer's strategy reaches it exactly, so "
                "the landings are expected at the bound, not below it",
                "every landing was turned into sigma and checked",
            ],
        },
    })


if __name__ == "__main__":
    main()
