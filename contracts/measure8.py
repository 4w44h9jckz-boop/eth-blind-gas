#!/usr/bin/env python3
"""Runs every Phase 8 measurement and writes results/phase-8/.

Part A, R4 with Sylvanite (decisions/0031 on the branch plan):
1. builds target/release/ticket-hash, and finds the driver r4s that
   `ext/setup.sh r4s` builds in target/ext/bin/ (or SYLVANITE_R4);
2. runs `forge test --match-contract HashK31MeasureTest --isolate`, which
   writes target/phase-8/gas.json for the three sets with k = 31;
3. starts `anvil --hardfork prague`, runs script/Phase7.s.sol:Phase7 at
   q8-k31-a13 with the retrieval r4s, which spends a ticket whose leaves were
   fetched with Sylvanite's B192, reads the accounts' state, and stops anvil;
4. runs `ticket-hash r4s` with B192 at the k = 31 sets and with V192 at
   Phase 7's six sets, `ticket-hash view-r4s` (and its control), and
   `r4s alter` for each suite.

Part B, the reveals (decisions/0032 on the branch plan):
5. runs `ticket-reveals` (crates/ticket-issuer), the harness and the count.

Each result names the date, the commit, the command, the input and the
toolchain. Local chains only.
Run from anywhere: python3 contracts/measure8.py [a|b]
"""
import datetime
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import measure7 as m7  # noqa: E402

ROOT = m7.ROOT
RAW = os.path.join(ROOT, "target", "phase-8")
OUT = os.path.join(ROOT, "results", "phase-8")
TOOL = m7.TOOL
PORT = "8548"
RPC = f"http://127.0.0.1:{PORT}"
SYLVANITE = ("note 000005 of github.com/anthropics/crypto-notes at a9d52cd52f439085d5bcb306a8c318cd258878e9 "
             "(MIT or CC0), built by ext/setup.sh r4s into target/ext/bin/r4s with this repository's stable "
             "toolchain (decisions/0031)")
SETS_K31 = ["q8-k31-a13", "q10-k31-a15", "q12-k31-a17"]
SETS7 = ["q8-k32-a12", "q8-k16-a16", "q10-k32-a14", "q10-k16-a18", "q12-k32-a16", "q12-k16-a20"]
# Phase 7's R4 with Pool at the same q and k = 32, against which B192 at
# k = 31 is compared (results/phase-7/r4.json, at 350c63a).
POOL_AT_K32 = {"q8-k31-a13": "q8-k32-a12", "q10-k31-a15": "q10-k32-a14", "q12-k31-a17": "q12-k32-a16"}
ALTER_TRIALS = 10000
VIEW_SESSIONS = 5000
VIEW_CONTROL_SESSIONS = 1000


def run(cmd, cwd=HERE, env=None):
    return m7.run(cmd, cwd=cwd, env=env)


def raw(name):
    with open(os.path.join(RAW, name)) as f:
        return json.load(f)


def write(name, body):
    path = os.path.join(OUT, name)
    with open(path, "w") as f:
        json.dump(body, f, indent=2, sort_keys=False)
        f.write("\n")
    print("wrote", os.path.relpath(path, ROOT), file=sys.stderr)


def save_json(out, name):
    with open(os.path.join(RAW, name), "w") as f:
        f.write(out + "\n")
    return json.loads(out)


def tool_json(args, name, env=None):
    return save_json(run([TOOL, *args], cwd=ROOT, env=env), name)


def cast_call(to, sig, *args):
    return run(["cast", "call", to, sig, *args, "--rpc-url", RPC]).split()[0]


def phase7(name):
    with open(os.path.join(ROOT, "results", "phase-7", name)) as f:
        return json.load(f)


def part_a(head, r4s_bin):
    env = {**os.environ, "SYLVANITE_R4": r4s_bin}

    # --- gas at the k = 31 sets --------------------------------------------
    run(["forge", "test", "--match-contract", "HashK31MeasureTest", "--isolate"], env=env)
    gas_raw = raw("gas.json")
    p7gas = phase7("gas.json")["output"]["sets"]
    gas_rows = {}
    for name in SETS_K31:
        g = gas_raw[name]
        k, a = 31, int(name.split("-a")[1])
        gas_rows[name] = {
            "params": {"k": k, "a": a, "q": 2 ** int(name[1:].split("-")[0])},
            **g,
            "paymaster_and_data_calldata_gas": m7.calldata_gas(g["paymaster_and_data_bytes"],
                                                               g["paymaster_and_data_zero_bytes"]),
            "check_fits_frames_draft_max_verify_gas_100000": g["check_execution_gas"] <= 100000,
            "validation_fits_erc7562_500000": g["validation_least_limit_key_mode"] <= 500000,
        }
    over = [n for n, r in gas_rows.items() if not r["validation_fits_erc7562_500000"]]
    write("gas.json", {
        **head("python3 contracts/measure8.py (runs: cd contracts && forge test --match-contract HashK31MeasureTest "
               "--isolate)",
               "one key per set from `ticket-hash key SET keccak256(\"eth-blind-gas: phase 7 gas key\")`; one "
               "key-mode ticket per set, signed by the issuer itself, since sigma is the same however it is fetched"),
        "output": {
            "claim": "at every set with k = 31 the 0x05 check fits ERC-7562's MAX_VERIFICATION_GAS of 500,000",
            "would_show_it_wrong": "at any k = 31 set, the check exceeds ERC-7562's MAX_VERIFICATION_GAS of 500,000",
            "verdict": "holds" if not over else "shown wrong at " + ", ".join(over),
            "sets": gas_rows,
            "beside_phase_7": {n: {k: p7gas[n][k] for k in ("sigma_bytes", "check_execution_gas",
                                                             "validation_least_limit_key_mode")}
                               for n in SETS7},
            "notes": [
                "the same test and payer as Phase 7 (contracts/test/HashTicket.t.sol, HashMeasureBase); "
                "beside_phase_7 is copied from results/phase-7/gas.json at 350c63a",
            ],
        },
    })

    # --- the spend on anvil --------------------------------------------------
    anvil = subprocess.Popen(["anvil", "--hardfork", "prague", "--port", PORT, "--silent"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if subprocess.run(["cast", "block-number", "--rpc-url", RPC], capture_output=True).returncode == 0:
                break
            time.sleep(0.2)
        senv = {**env, "PHASE7_RETRIEVAL": "r4s", "PHASE7_SET": "q8-k31-a13",
                "PHASE7_STATE": "../target/phase-8/anvil-state.json"}
        run(["forge", "script", "--rpc-url", RPC, "--broadcast", "--slow", "--gas-estimate-multiplier", "300",
             "script/Phase7.s.sol:Phase7"], env=senv)
        bdir = os.path.join(HERE, "broadcast", "Phase7.s.sol", "31337")
        shutil.copy(os.path.join(bdir, "run-latest.json"), os.path.join(RAW, "anvil-phase8.json"))
        state = raw("anvil-state.json")
        ep, pm, acct = state["entry_point"], state["paymaster"], state["account"]
        after = {
            "paymaster_spent_kappa": cast_call(pm, "spent(address)(bool)", state["kappa"]),
            "paymaster_redeemed": int(cast_call(pm, "redeemed()(uint256)")),
            "account_ether_wei": int(run(["cast", "balance", acct, "--rpc-url", RPC])),
            "account_entry_point_deposit_wei": int(cast_call(ep, "balanceOf(address)(uint256)", acct)),
            "account_code": run(["cast", "code", acct, "--rpc-url", RPC]),
        }
    finally:
        anvil.terminate()
        anvil.wait()
    with open(os.path.join(RAW, "anvil-phase8.json")) as f:
        d = json.load(f)
    by_hash = {r["transactionHash"]: r for r in d["receipts"]}
    txs = []
    for t in d["transactions"]:
        r = by_hash[t["hash"]]
        name = t.get("function") or ("deploy " + (t.get("contractName") or "?"))
        txs.append({"call": name.split("(")[0], "type": int(r["type"], 16), "gas_used": int(r["gasUsed"], 16),
                    "status": int(r["status"], 16),
                    "calldata_bytes": (len(t["transaction"].get("input", "0x")) - 2) // 2})
    handle = [x for x in txs if x["call"] == "handleOps"]
    spent = (all(x["status"] == 1 for x in txs) and len(handle) == 1 and handle[0]["type"] == 4
             and after["paymaster_spent_kappa"] == "true" and after["paymaster_redeemed"] == 1
             and after["account_ether_wei"] == 0)
    write("spend.json", {
        **head("python3 contracts/measure8.py (runs: forge script script/Phase7.s.sol:Phase7 --broadcast against "
               "anvil --hardfork prague, with PHASE7_SET=q8-k31-a13 and PHASE7_RETRIEVAL=r4s)",
               "set q8-k31-a13, key from keccak256(\"eth-blind-gas: phase 7 anvil key\"); the ticket's leaves "
               "fetched by R4 with Sylvanite's B192 (`ticket-hash issue q8-k31-a13 SEED r4s M`, run by the script "
               "through FFI)"),
        "output": {
            "claim": "one 0x05 ticket whose leaves were fetched by R4 with Sylvanite's B192 is spent through the "
                     "ERC-4337 paymaster on anvil from a fresh EIP-7702 account that holds no ether",
            "verdict": "holds" if spent else "does not hold",
            "retrieval": "r4s (B192)",
            "retrieval_up_bytes": state["retrieval_up_bytes"],
            "retrieval_down_bytes": state["retrieval_down_bytes"],
            "chi": state["chi"],
            "transactions": txs,
            "after": after,
            "notes": ["the same script and stand-in deployer as Phase 7 (decisions/0027), with the set and the "
                      "retrieval taken from the environment"],
        },
    })

    # --- R4 with Sylvanite at each set ---------------------------------------
    runs = {}
    for name in SETS_K31:
        runs[("b192", name)] = tool_json(["r4s", name, "b192"], f"r4s-b192-{name}.json", env=env)
    for name in SETS7:
        runs[("v192", name)] = tool_json(["r4s", name, "v192"], f"r4s-v192-{name}.json", env=env)
    p7r4 = phase7("r4.json")["output"]["sets"]
    compare = {}
    for name in SETS_K31:
        mine = runs[("b192", name)]["table_variant"]["bytes_per_ticket"]
        pool = p7r4[POOL_AT_K32[name]]["one"]["table_variant"]["bytes_per_ticket"]
        compare[name] = {"b192_bytes_per_ticket": mine, "pool_set": POOL_AT_K32[name],
                         "pool_bytes_per_ticket_phase_7": pool, "fewer": mine < pool}
    wrong = [n for n, c in compare.items() if not c["fewer"]]
    checks_ok = all(r["sigma_verifies"] and r["sigma_equals_issuers"] and r["driver"]["outputs_wrong"] == 0
                    for r in runs.values())
    write("r4s.json", {
        **head("python3 contracts/measure8.py (runs: target/release/ticket-hash r4s SET b192 at the k = 31 sets, "
               "and r4s SET v192 at Phase 7's six sets; each runs target/ext/bin/r4s once)",
               "the k = 31 sets of crates/ticket-hash SETS_K31 and the six of SETS; one key per set from the seed "
               "\"phase-7 measure\", its Sylvanite key from \"phase-8 sylvanite\"; one purchase per run of the "
               "fixed message 0, 1, ..., 105"),
        "output": {
            "claim": "R4 with B192 at k = 31 moves fewer bytes per ticket than R4 with Pool at k = 32 and the "
                     "same q, as Phase 7 measured it",
            "would_show_it_wrong": "R4 with B192 at k = 31 moves no fewer bytes per ticket than R4 with Pool at "
                                   "k = 32 and the same q, as Phase 7 measured it at 350c63a",
            "verdict": "holds" if not wrong else "shown wrong at " + ", ".join(wrong),
            "comparison": compare,
            "every_leaf_and_sigma_checked": checks_ok,
            "sylvanite": SYLVANITE,
            "sets": {f"{s}/{n}": r for (s, n), r in runs.items()},
            "notes": [
                "bytes per ticket are counted on the driver's localhost socket, the 4-byte frame lengths "
                "included; the key and its proof, which the buyer downloads and checks once a key, are in "
                "down_bytes_per_key",
                "issuer_s_per_key is the key's generation plus the table's evaluations, added up over the "
                "threads that ran them, plus the XOR; the wall time is in driver.table.issuer_wall_s",
                "buyer_s_per_key is the check of the key's proof (PublicKey::validate_any)",
                "post-quantum: Sylvanite rests on Module-LWE and a power-residue PRF for the issuer's key, and "
                "its privacy against the issuer is statistical under a validated key in the random oracle "
                "model (its README); SimplePIR in the PIR variant rests on LWE",
            ],
        },
    })

    # --- the issuer's view, and altered answers -------------------------------
    view = tool_json(["view-r4s", str(VIEW_SESSIONS)], "view.json", env=env)
    control = tool_json(["view-r4s", str(VIEW_CONTROL_SESSIONS), "leak"], "view-control.json", env=env)
    write("view.json", {
        **head(f"python3 contracts/measure8.py (runs: target/release/ticket-hash view-r4s {VIEW_SESSIONS}, and "
               f"view-r4s {VIEW_CONTROL_SESSIONS} leak as the control)",
               "q8-k31-a13 with B192; two fixed messages whose indices differ in every tree and in every bit of "
               "tree 0's index; the family of decisions/0031, item 7 and its note"),
        "output": {
            "claim": view["claim"],
            "would_show_it_wrong": view["would_show_it_wrong"],
            "verdict": "not told apart" if not view["told_apart"] else "told apart",
            "run": view,
            "control": control,
            "control_told_apart": control["told_apart"],
        },
    })
    alters = {}
    for suite in ("b192", "v192"):
        alters[suite] = save_json(run([r4s_bin, "alter", suite, str(ALTER_TRIALS)], cwd=ROOT), f"alter-{suite}.json")
    accepted = sum(a["accepted"] for a in alters.values())
    controls_ok = all(a["honest_controls"] == a["honest_controls_accepted"] for a in alters.values())
    write("alter.json", {
        **head(f"python3 contracts/measure8.py (runs: target/ext/bin/r4s alter b192 {ALTER_TRIALS}, and "
               f"alter v192 {ALTER_TRIALS})",
               "fresh keys per thread, fresh random inputs and a fresh request per trial; the four alterations "
               "of decisions/0031, item 6, taken in turn"),
        "output": {
            "claim": "the buyer accepts no answer that the issuer altered",
            "would_show_it_wrong": f"the buyer accepts any altered answer in the {ALTER_TRIALS} trials at either "
                                   "suite",
            "verdict": "holds" if accepted == 0 else f"shown wrong: {accepted} accepted",
            "honest_controls_all_accepted": controls_ok,
            "suites": alters,
            "sylvanite_states": "a wrong answer gets past the hidden checks with probability 2^-39 an attempt, "
                                "2^-42 for B192 (writeup/USE.md at a9d52cd, read 2026-12-23)",
            "notes": ["the three alterations of slot values are built from Sylvanite's core functions, as its "
                      "test cheating_server (code/sylvanite/tests/api.rs at a9d52cd) builds a cheating server"],
        },
    })


def part_b(head):
    out = run(["cargo", "run", "--release", "--locked", "-q", "-p", "ticket-issuer", "--bin", "ticket-reveals"],
              cwd=ROOT)
    rep = save_json(out, "reveals.json")
    write("reveals.json", {
        **head("python3 contracts/measure8.py b (runs: cargo run --release -p ticket-issuer --bin ticket-reveals)",
               "the runs of decisions/0032, item 7: committees of 4 and 7 resharing to themselves for six rounds, "
               "f Byzantine members that acknowledge everything and reveal nothing, acknowledgements and logs "
               "delayed as item 6 sets out; then Phase 5's committees with every acknowledgement in time; then, "
               "added after those runs, one member silent at committees of 4 and 7 (item 5's cost)"),
        "output": rep,
    })


def main():
    part = sys.argv[1] if len(sys.argv) > 1 else "all"
    commit = run(["git", "rev-parse", "HEAD"], cwd=ROOT)
    dirty = run(["git", "status", "--porcelain", "--", ".", ":!results"], cwd=ROOT) != ""
    date = datetime.date.today().isoformat()
    toolchain = {
        "solc": "0.8.28 (foundry.toml: via_ir, optimizer_runs 1000000, evm_version prague)",
        "forge": m7.first_line(["forge", "--version"]),
        "anvil": m7.first_line(["anvil", "--version"]),
        "rustc": m7.first_line(["rustc", "--version"]),
        "commonware": "commonware-cryptography 2026.11.0 (Cargo.toml)",
        "entry_point": "eth-infinitism/account-abstraction v0.9.0 b36a1ed52ae00da6f8a4c8d50181e2877e4fa410",
        "sylvanite": SYLVANITE,
        "machine": f"{os.cpu_count()} threads, " + m7.first_line(["sh", "-c", "grep -m1 'model name' /proc/cpuinfo"]),
    }
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)

    def head(command, inp):
        return {"phase": 8, "date": date, "commit": commit, "uncommitted_changes": dirty,
                "command": command, "input": inp, "toolchain": toolchain}

    if part in ("all", "a"):
        run(["cargo", "build", "--release", "--locked", "-p", "ticket-hash"], cwd=ROOT)
        part_a(head, m7.ext("SYLVANITE_R4", "r4s"))
    if part in ("all", "b"):
        part_b(head)


if __name__ == "__main__":
    main()
