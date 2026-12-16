"""Writes results/phase-5/ and vectors/phase5-run.json from target/phase-5/.

Called by committee/run.py (`all` or `write`). The reshare and read-crowd
measurements are run here, by ticket-vectors, at the same commit.
"""
import json
import os
import statistics
import subprocess
import sys


def sh(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if r.returncode != 0:
        sys.exit(f"failed: {' '.join(cmd)}\n{r.stderr[-2000:]}")
    return r.stdout.strip()


def dump(path, body):
    with open(path, "w") as f:
        json.dump(body, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"wrote {os.path.relpath(path)}", file=sys.stderr)


def stats(xs):
    xs = list(xs)
    if not xs:
        return None
    return {"n": len(xs), "min": min(xs), "median": statistics.median(xs), "max": max(xs)}


def daemon_summary(events):
    batches = [e for e in events if e["event"] == "batch"]
    items = [i for b in batches for i in b["items"]]
    return {
        "batches": [{"chain": b["chain"], "size": b["size"], "gas_used": b["gas_used"],
                     "gas_per_ticket": b["gas_used"] // b["size"], "compute_ms": b["compute_ms"],
                     "ms_send_to_receipt": b["ms_send_to_receipt"], "all_accepted": all(i["accepted"] for i in b["items"]),
                     "tx": b["tx"]} for b in batches],
        "blocks_bought_to_answered": stats(i["blocks_to_answer"] for i in items),
        "ms_seen_to_included": stats(i["ms_seen_to_included"] for i in items),
        "refused_by_policy": [e["id"] for e in events if e["event"] == "refused_by_policy" and e["chain"] == "anvil"],
        "errors": [e for e in events if e["event"] in ("error", "not_combined", "bad_request")],
    }


def machine():
    """The CPU the timings ran on: its model and how many cores it has."""
    model = "unknown"
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    return {"cpu": model, "cores": os.cpu_count()}


def write(raw, out, root):
    with open(os.path.join(raw, "run.json")) as f:
        r = json.load(f)
    src = r["source"]
    commit, date = src["commit"], src["date"]
    os.makedirs(out, exist_ok=True)
    toolchain = {
        "rustc": sh(["rustc", "--version"], root),
        "forge": sh(["forge", "--version"], root).splitlines()[0],
        "anvil": sh(["anvil", "--version"], root).splitlines()[0],
        "solc": "0.8.28",
        "ethrex": "https://github.com/lambdaclass/ethrex at a696cc0dca8c5d0378ccb1ef85ff4c62005f7ef5, "
                  "with frames/patches/*.patch",
        "machine": machine(),
    }
    command = ("cargo build --release -p ticket-tool -p ticket-issuer -p ticket-read -p ticket-vectors && "
               "python3 committee/run.py all (after frames/setup.sh)")
    head = {"phase": 5, "date": date, "commit": commit, "uncommitted_changes": src["uncommitted_changes"],
            "command": command, "toolchain": toolchain}
    an, fr = r["anvil"], r["ethrex"]
    chains = (f"a fresh anvil (Prague, a block a second, chain 31337) for the ERC-4337 route and a fresh local "
              f"ethrex (frames/setup.sh, chain {fr['chain_id']}) for the frames route; "
              "contracts/script/Phase5.s.sol registers one public key on both, D = 0.01 ether, f = 0.0001 ether, "
              "B = 20 blocks, b = 0.05 ether, bond 1 ether")

    # The committees, and what each daemon did.
    starts = []
    epochs = []
    for e in r["epochs"]:
        ev = e["events"]
        st = next(x for x in ev if x["event"] == "start")
        starts.append(st)
        blames = [{k: x[k] for k in ("chain", "chi", "id", "member", "request", "value", "signature")}
                  for x in ev if x["event"] == "blame"]
        epochs.append({"committee": e["committee"], "history": e["history"], "size": st["size"],
                       "quorum": st["quorum"], "faulty_members": e["faulty"], "replay_ms": st["replay_ms"],
                       "pk": st["pk"], "daemon": daemon_summary(ev), "blamed": blames})
    old_ev = r["old_committee"]["events"]
    old_start = next(x for x in old_ev if x["event"] == "start")
    spends = [{"route": s["route"], "committee": s["committee"],
               "when": ("by the first committee, after the handoff to the third"
                        if s.get("old_committee_after_handoff") else
                        "after the last reshare" if s.get("after_last_reshare") else "in its committee's turn"),
               "included": s.get("included", s.get("status") == 1),
               "succeeded": (s.get("operation_succeeded") if s["route"] == "erc-4337"
                             else s.get("status") == 1),
               "gas_used": s.get("gas_used"),
               "tx": s.get("tx") or s.get("tx_hash")} for s in r["spends"]]
    by = {}
    for s in spends:
        if s["succeeded"]:
            by.setdefault(s["route"], set()).add(s["committee"])
    all_answers = [b for e in epochs for b in e["daemon"]["batches"]]
    committee = dict(head, **{
        "claim": "tickets issued by three successive committees under one key are spent on both routes",
        "would_show_it_wrong": "a reshare changes the key, or the new committee cannot sign",
        "input": chains + "; committees " + ", ".join(r["histories"]) +
                 " (N:ROUND:SEED, a key generation then reshares); the second committee's member 1 answers wrongly",
        "output": {
            "key_on_both_chains": r["pk"],
            "pk_the_same_for_every_committee": len({s["pk"] for s in starts} | {old_start["pk"], r["pk"]}) == 1,
            "committees": epochs,
            "spends": spends,
            "spent_on_both_routes_by_committee": {k: sorted(v) for k, v in by.items()},
            "every_committee_on_both_routes": all(by.get(k) == {1, 2, 3} for k in ("erc-4337", "frames")),
            "old_committee_after_handoff": {
                "history": old_start["history"], "size": old_start["size"],
                "answered": daemon_summary(old_ev)["batches"],
                "its_tickets_spent": [s for s in spends if s["when"].startswith("by the first committee")],
            },
            "answer_gas": {"batches": len(all_answers),
                           "per_ticket_by_batch_size": sorted({(b["chain"], b["size"], b["gas_per_ticket"])
                                                               for b in all_answers})},
            "frames_payer_redeemed": r["payers"]["frames"]["redeemed"],
            "issued": {"erc-4337 key": r["payers"]["erc-4337"]["key"]["issued"],
                       "frames key": r["payers"]["frames"]["key"]["issued"]},
        },
    })
    dump(os.path.join(out, "committee.json"), committee)

    ex = r["epochs"][0]["expiry"]
    dump(os.path.join(out, "expiry.json"), dict(head, **{
        "claim": "a request left unanswered for more than B blocks is refunded exactly and burns b of the bond; "
                 "a key whose bond falls below b sells no more",
        "input": chains + "; the daemon refuses one buyer by policy; a second key under the same public key, "
                 "bond 0.05 ether, is watched by no committee",
        "output": dict(ex, refund_exact=ex["refused_buyer"]["buyer_balance_change_wei"] == ex["expected_refund_wei"],
                       burn_exact=ex["refused_buyer"]["burned_wei"] == ex["burn_wei"]),
    }))

    rd = r["read"]
    answered = [c for c in rd["cases"] if c.get("verdict") == "answered"]
    dump(os.path.join(out, "read.json"), dict(head, **{
        "claim": "one read is answered by a server that saw only a ticket",
        "would_show_it_wrong": "a read server can tell a read ticket from a gas ticket's buyer beyond the shared crowd",
        "input": chains + f"; read tickets bought under the ERC-4337 chain's key and answered by the third "
                 f"committee; the table: {rd['table_accounts']} accounts at block {rd['block']}",
        "output": {
            "cases": [{k: c.get(k) for k in ("name", "variant", "status", "verdict", "refusal", "expected",
                                              "account", "node", "matches_node", "bytes", "ms_request")}
                      for c in rd["cases"]],
            "every_case_as_expected": all((c.get("verdict") == "answered") == (c["expected"] == "answered")
                                          and (c["expected"] == "answered" or c.get("refusal") == c["expected"])
                                          for c in rd["cases"]),
            "answers_match_the_node": all(c.get("matches_node") for c in answered),
            "what_the_server_logged": rd["server_log"],
            "purchases_on_chain": {"shapes": r["purchases"]["shapes"], "same_shape": r["purchases"]["same_shape"],
                                   "what": "each purchase's call data length, value, target and selector, "
                                           "for gas tickets and read tickets under the same key"},
        },
    }))

    # Phase 5's measurements by ticket-vectors, at the same commit.
    vec = os.path.join(root, "target", "release", "ticket-vectors")
    dump(os.path.join(out, "reshare.json"), dict(head, **{
        "command": "cargo build --release -p ticket-vectors && ./target/release/ticket-vectors reshare 5",
        "input": "for each size: a key generation among `from`, then a reshare to `to`, five runs with seeds of "
                 "their own; the sizes were fixed in crates/ticket-vectors/src/main.rs before the first run",
        "output": json.loads(sh([vec, "reshare", "5"], root)),
    }))
    dump(os.path.join(out, "read-crowd.json"), dict(head, **{
        "command": "cargo build --release -p ticket-vectors && ./target/release/ticket-vectors read-crowd 20000 5",
        "input": "20000 requests of each kind, wallet seeds from ChaCha20 seeded with 5; the family of tests "
                 "and its threshold are Phase 1's",
        "output": json.loads(sh([vec, "read-crowd", "20000", "5"], root)),
    }))

    # The fixtures the tests check offline.
    tickets = {t["id"]: t for t in r["tickets"] if t["route"] in ("erc-4337", "frames")}
    fixtures = {
        "description": "Phase 5's run, checked offline by crates/ticket-read/tests/phase5_run.rs: every spent "
                       "ticket verifies under the one key for its payer and slot; every blame's evidence shows "
                       "its member's fault under the committee's replayed history; the read tickets verify for "
                       "the read server and for no other payer.",
        "source": {"commit": commit, "date": date},
        "pk": r["pk"],
        "histories": r["histories"],
        "spent": [],
        "blamed": [dict(b, history=e["history"]) for e in epochs for b in e["blamed"]],
        "read": {"server": rd["server"], "chi": an["chi"],
                 "tickets": [{k: t[k] for k in ("payer", "pay", "committee")} for t in rd["tickets"]]},
    }
    seen = set()
    for s in r["spends"]:
        t = None
        for c in r["tickets"]:
            if c["route"] == s["route"] and c["id"] == s["ticket_id"] and c["committee"] == s["committee"]:
                t = c
        if t is None or (s["route"], t["id"]) in seen:
            continue
        seen.add((s["route"], t["id"]))
        fixtures["spent"].append({
            "route": s["route"], "committee": t["committee"], "chi": t["chi"], "payer": t["payer"],
            "sender": t["sender"], "nonce": t["nonce"], "pay": t["pay"],
            "tx": s.get("tx") or s.get("tx_hash"),
            "frames_raw": s.get("fixture", {}).get("raw"),
        })
    del tickets
    dump(os.path.join(root, "vectors", "phase5-run.json"), fixtures)
