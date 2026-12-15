#!/usr/bin/env python3
"""Runs Phase 2's measurements and writes results/phase-2/.

1. builds target/release/ticket-tool;
2. runs `forge test --match-contract MeasureTest --isolate`, whose tests write
   their numbers under target/phase-2/;
3. starts `anvil --hardfork prague`, runs script/Lifecycle.s.sol's Lifecycle
   with --broadcast, mines past the expiry, runs Expire, reads the receipts and
   the accounts' state, and stops anvil;
4. writes one JSON file per measurement under results/phase-2/, each naming
   the date, the commit, the command, the input and the toolchain.

Local chains only: the scripts refuse any chain id but anvil's 31337.
Run from anywhere: python3 contracts/measure.py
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
RAW = os.path.join(ROOT, "target", "phase-2")
OUT = os.path.join(ROOT, "results", "phase-2")
PORT = "8546"
RPC = f"http://127.0.0.1:{PORT}"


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


def receipts(path):
    with open(path) as f:
        d = json.load(f)
    by_hash = {r["transactionHash"]: r for r in d["receipts"]}
    rows = []
    for t in d["transactions"]:
        r = by_hash[t["hash"]]
        name = t.get("function") or ("deploy " + (t.get("contractName") or "?"))
        rows.append({
            "call": name.split("(")[0] if "(" in name else name,
            "type": int(r["type"], 16),
            "gas_used": int(r["gasUsed"], 16),
            "status": int(r["status"], 16),
        })
    return rows


def main():
    commit = run(["git", "rev-parse", "HEAD"], cwd=ROOT)
    dirty = run(["git", "status", "--porcelain", "--", ".", ":!results"], cwd=ROOT) != ""
    date = datetime.date.today().isoformat()
    toolchain = {
        "solc": "0.8.28 (foundry.toml: via_ir, optimizer_runs 1000000, evm_version prague)",
        "forge": first_line(["forge", "--version"]),
        "anvil": first_line(["anvil", "--version"]),
        "rustc": first_line(["rustc", "--version"]),
        "entry_point": "eth-infinitism/account-abstraction v0.9.0 b36a1ed52ae00da6f8a4c8d50181e2877e4fa410",
    }

    run(["cargo", "build", "--release", "--locked", "-p", "ticket-tool"], cwd=ROOT)
    shutil.rmtree(RAW, ignore_errors=True)
    os.makedirs(RAW)
    os.makedirs(OUT, exist_ok=True)
    test_cmd = ["forge", "test", "--match-contract", "MeasureTest", "--isolate"]
    run(test_cmd)

    anvil = subprocess.Popen(
        ["anvil", "--hardfork", "prague", "--port", PORT, "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if subprocess.run(["cast", "block-number", "--rpc-url", RPC],
                              capture_output=True).returncode == 0:
                break
            time.sleep(0.2)
        script = ["forge", "script", "--rpc-url", RPC, "--broadcast", "--slow",
                  "--gas-estimate-multiplier", "300"]
        run(script + ["script/Lifecycle.s.sol:Lifecycle"])
        bdir = os.path.join(HERE, "broadcast", "Lifecycle.s.sol", "31337")
        shutil.copy(os.path.join(bdir, "run-latest.json"), os.path.join(RAW, "anvil-lifecycle.json"))
        state = raw("anvil-state.json")
        ep, pm = state["entry_point"], state["paymaster"]
        accounts = {}
        for key in ("account_key_mode", "account_slot_mode"):
            a = state[key]
            accounts[key] = {
                "address": a,
                "ether_wei": int(run(["cast", "balance", a, "--rpc-url", RPC])),
                "entry_point_deposit_wei": int(cast_call(ep, "balanceOf(address)(uint256)", a)),
                "code": run(["cast", "code", a, "--rpc-url", RPC]),
            }
        redeemed = int(cast_call(pm, "redeemed()(uint256)"))
        run(["cast", "rpc", "anvil_mine", "6", "--rpc-url", RPC])
        run(script + ["script/Lifecycle.s.sol:Expire"])
        shutil.copy(os.path.join(bdir, "run-latest.json"), os.path.join(RAW, "anvil-expire.json"))
        run(["cast", "rpc", "evm_setNextBlockTimestamp", str(state["bond_held_until"] + 1), "--rpc-url", RPC])
        run(["cast", "rpc", "anvil_mine", "1", "--rpc-url", RPC])
        run(script + ["script/Lifecycle.s.sol:Close"])
        shutil.copy(os.path.join(bdir, "run-latest.json"), os.path.join(RAW, "anvil-close.json"))
    finally:
        anvil.terminate()
        anvil.wait()

    life = [r for f in ("anvil-lifecycle.json", "anvil-expire.json", "anvil-close.json")
            for r in receipts(os.path.join(RAW, f))]
    assert all(r["status"] == 1 for r in life), "a transaction failed"
    bundles = [r["type"] for r in life if r["call"] == "handleOps"]
    assert bundles[:2] == [4, 4], "the first spends do not carry an EIP-7702 authorization"

    def head(command, inp):
        return {"phase": 2, "date": date, "commit": commit, "uncommitted_changes": dirty,
                "command": command, "input": inp, "toolchain": toolchain}

    measure_cmd = "python3 contracts/measure.py (runs: cd contracts && " + " ".join(test_cmd) + ")"
    committee = "a three-of-four committee from Commonware's key generation, ticket-tool keygen 4 0 7"

    # --- the anvil lifecycle -------------------------------------------------
    calls = {}
    for r in life:
        calls.setdefault(r["call"], []).append(r["gas_used"])
    handle = calls["handleOps"]
    answers = calls["answer"]
    write("lifecycle.json", {
        **head("python3 contracts/measure.py (runs: forge script script/Lifecycle.s.sol:Lifecycle --broadcast, "
               "then cast rpc anvil_mine 6, then forge script script/Lifecycle.s.sol:Expire --broadcast, then "
               "evm_setNextBlockTimestamp past the bond's hold and forge script script/Lifecycle.s.sol:Close "
               "--broadcast, against anvil --hardfork prague)",
               "D = 0.01 ether, f = 0.0001 ether, b = 0.05 ether, bond 1 ether, B = 5 blocks, K = 4, stake 1 ether; "
               + committee + "; operations with verification and call gas limits of 100,000, preVerificationGas "
               "50,000, paymaster limits 300,000 and 80,000, maxFeePerGas 10 gwei, maxPriorityFeePerGas 1 gwei"),
        "output": {
            "claim": "a key's whole life runs on a local Prague chain against a freshly deployed EntryPoint v0.9.0",
            "transactions": life,
            "accounts_after": accounts,
            "paymaster_redeemed": redeemed,
            "notes": [
                "every transaction has status 1",
                "both accounts are fresh EIP-7702 accounts that never held ether: their authorization rode in the "
                "type-4 transaction of the bundle that spent their first ticket",
                "the key-mode account's second operation is paid from its credit, with no ticket",
                "handleOps rows, in order: key-mode ticket with the authorization, slot-mode ticket with the "
                "authorization, the operation paid from the credit",
                "answer rows, in order: batches of 1, 2, 4, 8 and 16, then the slot-mode ticket alone",
            ],
        },
    })

    # --- gas -------------------------------------------------------------------
    checks, batches, paymaster = raw("checks.json"), raw("batches.json"), raw("paymaster.json")
    batch_sizes = [1, 2, 4, 8, 16]
    receipt_answers = {str(k): {"gas_used": g, "per_ticket": g // k} for k, g in zip(batch_sizes, answers[:5])}
    write("gas.json", {
        **head(measure_cmd + " and the anvil run of lifecycle.json",
               committee + "; checks on the tickets and answers that run made"),
        "output": {
            "claim": "the paymaster's validation fits ERC-7562's MAX_VERIFICATION_GAS of 500,000",
            "verdict": "holds" if max(paymaster["validation_least_limit_key_mode"],
                                      paymaster["validation_least_limit_slot_mode"]) < 500000 else "shown wrong",
            "checks_execution_gas": checks,
            "paymaster": paymaster,
            "answer_batches_execution_gas": batches,
            "receipts_anvil_prague": {
                "register": calls["register"][0],
                "deployPayer_with_stake": calls["deployPayer"][0],
                "buy": sorted(calls["buy"])[len(calls["buy"]) // 2],
                "answer_by_batch_size": receipt_answers,
                "topUp": calls["topUp"][0],
                "expire": calls["expire"][0],
                "withdrawFees": calls["withdrawFees"][0],
                "withdrawBond": calls["withdrawBond"][0],
                "handleOps_key_mode_first_spend_with_7702_authorization": handle[0],
                "handleOps_slot_mode_first_spend_with_7702_authorization": handle[1],
                "handleOps_paid_from_credit_no_ticket": handle[2],
            },
            "notes": [
                "execution gas is measured inside the call with gasleft() under forge test --isolate and excludes "
                "the transaction's intrinsic gas; receipts are whole transactions on anvil",
                "the least limits are the least paymasterVerificationGasLimit and paymasterPostOpGasLimit for which "
                "the operation succeeds, found by bisection; they include the first write of the redemption counter "
                "and, in key mode, of kappa's spent record, both zero to nonzero",
                "buy is the median of the purchases' receipts",
            ],
        },
    })

    # --- h ---------------------------------------------------------------------
    h = raw("postop-overhead.json")
    write("postop-overhead.json", {
        **head(measure_cmd, committee + "; two key-mode tickets bought, so that the payer's deposit does not cap "
               "the credit; one key-mode operation, postOp limits from the least that completes to 60,000 above it "
               "in steps of 1,000, the sender's deposit empty before each run"),
        "output": {
            "claim": ("the final cost is at most c + (g + h) * p, with h the paymaster's POSTOP_OVERHEAD, so that a "
                      "ticket draws at most D from the payer, final cost and credit together"),
            "verdict": "holds" if h["bound_holds_with_h_in_contract"] else "shown wrong",
            **h,
            "notes": [
                "h_observed is (final actualGasCost - c) / p - g: the EntryPoint's own gas around postOp, plus its "
                "penalty on unused postOp gas, beyond the limit g",
                "it is largest at the tightest limit, since unused postOp gas above 40,000 is charged at 10%",
                "the test also asserts, at each limit, that the credit is D - (c + (g + h) * p) and that the final "
                "cost plus the credit is at most D; with h set to 0 in the contract both assertions fail",
            ],
        },
    })

    # --- forgery ---------------------------------------------------------------
    f8, f16, prove = raw("forgery-8.json"), raw("forgery-16.json"), raw("prove-forgery.json")
    write("forgery.json", {
        **head(measure_cmd, committee + "; K = 4, D = 0.01 ether; 8 and then 16 tickets bought and answered; the "
               "forger, holding the committee's shares, signs tickets nobody bought and spends each from a fresh "
               "account with the default limits until the payer cannot cover one more, and calls topUp once a block"),
        "output": {
            "claim": ("docs/spec/08-threats.md: t colluding issuers minting tickets for themselves are stopped by the "
                      "circuit breaker, and the loss is bounded by K * D per payer between refills"),
            "verdict": "shown wrong for the breaker as specified: it trips only once the pot is empty",
            "runs": [f8, f16],
            "evidence_trip_gas": prove,
            "notes": [
                "each forged ticket draws close to D from the payer, the credit to the forger's own deposit included, "
                "and the pot holds D per issued ticket, so the count of redemptions passes the count issued only "
                "when the pot is gone",
                "the honest holders' spends are then refused by the EntryPoint (AA31) before the payer counts them",
                "K * D bounds the forger's take per block, not in total",
                "added after this result: proveForgery trips the breaker and burns the bond on evidence, unspent "
                "key-mode tickets that, with the redemptions, outnumber the tickets issued; the count's own trip "
                "burns the bond too; and a bond not burned returns to the registrant after end + G and a hold",
            ],
        },
    })

    # --- parameters ----------------------------------------------------------
    drawn = [round(100 * r["value_drawn_wei"] / (r["issued"] * r["denomination_wei"]), 1) for r in (f8, f16)]
    answer1 = receipt_answers["1"]["gas_used"]
    answer16 = receipt_answers["16"]["per_ticket"]
    gwei = 10**9
    write("parameters.json", {
        **head("derived by python3 contracts/measure.py from gas.json and forgery.json of the same run",
               "the receipts and least limits of gas.json; gas prices of 10, 30 and 100 gwei as round scenarios, "
               "not measured; 12-second slots"),
        "output": {
            "claim": "Phase 2 proposes B, b, K and the grace period G from the measured costs",
            "B_blocks": {
                "proposal": 300,
                "reason": ("an hour at 12-second slots: long enough for a committee to batch, which cuts the cost "
                           f"of an answer from {answer1} gas alone to {answer16} gas a ticket in a batch of 16, "
                           "and short enough that a refused buyer waits an hour for the refund. Phase 5 measures "
                           "how fast a committee answers and revisits it"),
            },
            "b_wei": {
                "proposal_rule": "b at least the cost of answering one request alone at a high gas price",
                "answer_alone_gas": answer1,
                "cost_of_answer_alone_wei": {f"{p}_gwei": answer1 * p * gwei for p in (10, 30, 100)},
                "proposal": "0.03 ether, above the 100 gwei cost, so refusing a buyer never costs the issuers less "
                            "than answering",
                "proposal_above_the_100_gwei_cost": 3 * 10**16 > answer1 * 100 * gwei,
            },
            "bond": {
                "proposal_rule": ("enough for the expiries a committee might suffer, and, since a shown forgery "
                                  "burns the whole bond, at least the pot a colluding committee could take: the forgery "
                                  f"runs drew {drawn[0]}% and {drawn[1]}% of the value issued (D a ticket) "
                                  "before the count tripped"),
            },
            "K": {
                "proposal": 4,
                "reason": ("K now bounds the rate of a forgery, K * D a block per payer, and the pending operations a "
                           "node reserves against a payer (A-7); it does not bound the total, which is the pot. "
                           "4 serves the Phase 3 bundler tests; a busy key sizes K to its spends per block"),
            },
            "G_seconds": {
                "proposal": 86400,
                "reason": ("a day: a ticket bought just before end waits at most B blocks for its answer, and then "
                           "the wallet's random delay, both well inside a day. Tickets spent in the grace period sit "
                           "in a smaller crowd, so G stays small against the window: 1/30 of a 30-day window"),
            },
        },
    })

    # --- alternatives to answers checked on chain --------------------------
    alt = {}
    for k in ("1", "2", "4", "8", "16", "32"):
        b = batches[k]
        alt[k] = {
            "checked_on_chain_answer_execution_gas_per_ticket": b["answer_call_execution_gas_per_ticket"],
            "weighted_check_execution_gas": b["weighted_check_all_good"],
            "unchecked_answer_execution_gas_per_ticket":
                (b["answer_call_execution_gas"] - b["weighted_check_all_good"]) // b["batch_size"],
        }
    write("alternatives.json", {
        **head(measure_cmd, "the answer batches of gas.json"),
        "output": {
            "claim": "prices the two alternatives to answers checked on chain (docs/spec/03-issuance.md, section 5)",
            "by_batch_size": alt,
            "answers_off_chain": ("no answer transaction: saves the whole answer cost above, and loses the refund "
                                  "and the bond's burn, since the contract cannot tell an answered request from an "
                                  "ignored one"),
            "answers_unchecked_with_challenge": {
                "posting": "the answer call less its weighted check, per ticket above",
                "challenge_execution_gas": checks["check_answer"],
                "settlement": ("the money moves after a challenge window, which needs a second write per request "
                               "or a lazy settlement on refill, not built here"),
            },
            "notes": [
                "execution gas from forge test --isolate; the unchecked figure subtracts the measured weighted check "
                "from the measured answer call, and is an estimate of a contract not built",
            ],
        },
    })


if __name__ == "__main__":
    main()
