#!/usr/bin/env python3
"""Runs Phase 4 on a local EIP-8141 chain and writes results/phase-4/ and
the fixtures in vectors/frames-run.json.

The chain is ethrex, branch eip-8141-proof-frames at a696cc0d, with this
repository's three patches (frames/patches/): `HASCLAIM` and the default code
as the draft of 2026-12-11 has them, `ethrex_simulateFrameTransaction`, and
the index of a validation frame that reverted in the client's refusal. It
runs in dev mode (a block a second) from the client's own Hegota genesis with
two development accounts added, a larger block (see `BLOCK_GAS_LIMIT`), and
its validation budget raised to 500,000 gas by its own flag, as
docs/spec/05-route-frames.md, section 4, says.

The runs:

1. `direct`: frame transactions sent to the client alone. Fresh senders paid
   under both keys; then, for other tickets, each copy an attacker can make
   of a bound transaction, a junk ticket and transactions the payer refuses,
   then the real transaction.
2. `skandha`: two skandha nodes, A and B, without and then with this
   repository's frames admission profile (skandha/patches/0003).
   Transactions are sent to A alone; B hands what it admits to the client.
   Fresh senders paid, junk refused before simulation, copies of a bound
   transaction refused.
3. `write`: writes results/phase-4/ and vectors/frames-run.json from the last
   run of all three parts, kept in target/phase-4/run.json; `all` does this
   at its end.

Needs frames/setup.sh (the client), skandha/setup.sh (the nodes) and
`cargo build --release -p ticket-tool` first. Local chains only.
Run from anywhere: python3 frames/run.py [all|direct|skandha|write]
"""
import collections
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CONTRACTS = os.path.join(ROOT, "contracts")
ETHREX_SRC = os.path.join(ROOT, "target", "ethrex", "src")
ETHREX = os.path.join(ETHREX_SRC, "target", "release-fast", "ethrex")
TOOL = os.path.join(ROOT, "target", "release", "ticket-tool")
RAW = os.path.join(ROOT, "target", "phase-4")
OUT = os.path.join(ROOT, "results", "phase-4")
ETHREX_COMMIT = "a696cc0dca8c5d0378ccb1ef85ff4c62005f7ef5"
PROFILE = "ethrex-a696cc0d"
HTTP_PORT, AUTH_PORT, P2P_PORT = 18545, 18551, 30313
CHAIN = f"http://127.0.0.1:{HTTP_PORT}"
# A well-known development account (anvil's first), funded in the genesis.
DEV_ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
# The second issuer set's registrant (anvil's second account).
DEV_ADDRESS_2 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
# A key for the attacker's own sender and one-time key: a fixed label.
ATTACKER_SECRET = "0x" + hashlib.sha256(b"eth-blind-gas phase 4: attacker").hexdigest()
VERIFY_BUDGET = 500_000
# The client prices state as EIP-8037 does (1530 gas a byte, from a reservoir
# that a gas limit above 2^24 fills), so the issuer contract's deployment
# alone needs about 31 million gas: more than the fixture's 25 million block.
# The local chain's block is raised. forge estimates without that pricing, so
# the setup skips its simulation and takes the client's own estimates.
BLOCK_GAS_LIMIT = 300_000_000
GAS_ESTIMATE_MULTIPLIER = 150
# Gas limits of the frames. The state pools follow EIP-8037 as the client
# prices it, 1530 gas a byte: the pay frame's APPROVE creates the fresh sender's
# account (120 bytes), and the transfer may create the recipient's balance slot
# (64 bytes).
STATE_BYTE = 1530
LIMITS = {"proof": 5_000, "expiry": 10_000, "verify": 10_000, "pay": 250_000,
          "pay_state": 120 * STATE_BYTE, "post_op": 30_000}
TIP = 1_000_000_000


def run(cmd, cwd=ROOT, env=None):
    print("+", " ".join(cmd)[:300], file=sys.stderr)
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, env=env)
    if r.returncode != 0:
        sys.stderr.write(r.stdout[-4000:] + r.stderr[-4000:])
        sys.exit(f"failed: {' '.join(cmd)[:300]}")
    return r.stdout.strip()


def rpc(method, params, url=CHAIN):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.loads(r.read())
    return out


def call(method, params, url=CHAIN):
    out = rpc(method, params, url)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def wait_rpc(url):
    for _ in range(600):
        try:
            call("eth_blockNumber", [], url)
            return
        except Exception:
            time.sleep(0.2)
    sys.exit(f"{url} did not answer")


def port_free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def stop(p):
    """Stops a process started in its own session, and its children."""
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        p.wait(timeout=20)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()


def sha256_file(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def genesis(path):
    """The client's own Hegota genesis, with two development accounts funded."""
    with open(os.path.join(ETHREX_SRC, "fixtures", "genesis", "l1-hegota.json")) as f:
        g = json.load(f)
    for a in (DEV_ADDRESS, DEV_ADDRESS_2):
        g["alloc"][a.lower()] = {"balance": hex(10**24)}
    g["gasLimit"] = hex(BLOCK_GAS_LIMIT)
    with open(path, "w") as f:
        json.dump(g, f)
    return g["config"]["chainId"]


def start_chain(name):
    for port in (HTTP_PORT, AUTH_PORT, P2P_PORT):
        for _ in range(150):
            if port_free(port):
                break
            time.sleep(0.2)
        else:
            sys.exit(f"port {port} is busy")
    d = os.path.join(RAW, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    chain_id = genesis(os.path.join(d, "genesis.json"))
    log = open(os.path.join(d, "ethrex.log"), "w")
    p = subprocess.Popen(
        [ETHREX, "--dev", "--network", os.path.join(d, "genesis.json"), "--datadir", os.path.join(d, "data"),
         "--http.port", str(HTTP_PORT), "--http.api", "eth,net,web3,debug,txpool",
         "--authrpc.port", str(AUTH_PORT), "--p2p.port", str(P2P_PORT), "--discovery.port", str(P2P_PORT),
         "--mempool.max-verify-gas", str(VERIFY_BUDGET), "--builder.gas-limit", str(BLOCK_GAS_LIMIT),
         "--log.level", "info"],
        stdout=log, stderr=subprocess.STDOUT, start_new_session=True, cwd=d)
    wait_rpc(CHAIN)
    # The genesis block keeps the fixture's timestamp; wait for a block of the
    # dev producer's, at the present time, before anything reads the time.
    for _ in range(300):
        if int(call("eth_blockNumber", []), 16) >= 1:
            break
        time.sleep(0.2)
    else:
        sys.exit("the chain produced no block")
    return p, chain_id, d


def payer_profile():
    with open(os.path.join(ROOT, "vectors", "frames-payer.json")) as f:
        return json.load(f)["profiles"][PROFILE]


def setup(chain_id):
    env = dict(os.environ, CHAIN_ID=str(chain_id), FRAMES_INITCODE=payer_profile()["initcode"])
    run(["forge", "script", "script/Phase4.s.sol:Setup", "--rpc-url", CHAIN, "--broadcast", "--slow",
         "--skip-simulation", "--gas-estimate-multiplier", str(GAS_ESTIMATE_MULTIPLIER)], cwd=CONTRACTS, env=env)
    # The gas each setup transaction used, under the client's pricing.
    with open(os.path.join(CONTRACTS, "broadcast", "Phase4.s.sol", str(chain_id), "run-latest.json")) as f:
        b = json.load(f)
    used = {}
    for t, r in zip(b["transactions"], b["receipts"]):
        if int(r["status"], 16) != 1:
            sys.exit("a setup transaction failed")
        name = t.get("function") or f"create {t.get('contractName')}"
        used.setdefault(name.split("(")[0], []).append(int(r["gasUsed"], 16))
    with open(os.path.join(RAW, "setup.json")) as f:
        s = json.load(f)
    s["gas_used"] = used
    return s


def word(x):
    return format(x, "064x")


def transfer_call(token, to, amount):
    return {"target": token, "data": "0xa9059cbb" + word(int(to, 16)) + word(amount), "gas": 60_000,
            "state": 64 * STATE_BYTE}


# A pay frame limit below the pay frame's own use (125,010 in
# results/phase-4/direct.json): a well-shaped transaction under a valid ticket
# that fails validation all the same, which the profile leaves to simulation.
LOW_PAY_GAS = 100_000


def frames_tx(s, ticket, chain_id, variant="valid", recipient=None):
    t = s["tickets"][str(ticket)]
    limits, tool_variant = LIMITS, variant
    if variant == "low_pay_gas":
        limits, tool_variant = {**LIMITS, "pay": LOW_PAY_GAS}, "valid"
    spec = {
        "profile": PROFILE,
        "chain_id": chain_id,
        "sender_secret": "0x" + word(int(t["sender_secret"])),
        "nonce": int(t["nonce"]),
        "payer": t["payer"],
        "pay": t["pay"],
        "kappa_secret": t["kappa_secret"],
        "deadline": int(s["until"]),
        "calls": [transfer_call(s["token"], recipient or DEV_ADDRESS, 10**18)],
        "max_fee": str(int(s["denomination"])),
        "tip": TIP,
        "limits": limits,
        "variant": tool_variant,
        "attacker_secret": ATTACKER_SECRET,
    }
    out = json.loads(run([TOOL, "frames-tx", json.dumps(spec)]))
    out["input"] = spec
    return out


def send(raw, url=CHAIN):
    out = rpc("eth_sendRawTransaction", [raw], url)
    if "error" in out:
        return {"accepted": False, "error": out["error"].get("message")}
    return {"accepted": True, "hash": out["result"]}


# EIP-8141's MAX_VERIFY_GAS, in the draft of 2026-12-11.
DRAFT_VERIFY_BUDGET = 100_000


def simulate(raw, budget=None):
    params = [raw, "latest"] + ([{"maxVerifyGas": budget}] if budget else [])
    return call("ethrex_simulateFrameTransaction", params)


def frame_gas(r):
    """Each frame's status and gas, from the client's receipt."""
    return [{"status": int(f["status"], 16), "execution": int(f["executionGasUsed"], 16),
             "state": int(f["stateGasUsed"], 16)} for f in r.get("frameReceipts", [])]


def receipt(h, timeout=30):
    for _ in range(int(timeout / 0.25)):
        r = call("eth_getTransactionReceipt", [h])
        if r is not None:
            return r
        time.sleep(0.25)
    return None


def erc20_balance(token, who):
    return int(call("eth_call", [{"to": token, "data": "0x70a08231" + word(int(who, 16))}, "latest"]), 16)


def redeemed(payer):
    return int(call("eth_call", [{"to": payer, "data": "0xe231bff0"}, "latest"]), 16)


def balance(who):
    return int(call("eth_getBalance", [who, "latest"]), 16)


def direct(chain_id, s):
    """Frame transactions to the client alone."""
    keys = [s["keys"]["0"], s["keys"]["1"]]
    before = {k["payer"]: {"balance": balance(k["payer"]), "redeemed": redeemed(k["payer"])} for k in keys}
    out = {"cases": [], "fixtures": []}

    def case(name, ticket, variant, expect, wait=True):
        tx = frames_tx(s, ticket, chain_id, variant)
        verdict = simulate(tx["raw"])
        row = {"name": name, "ticket": ticket, "variant": variant, "sender": tx["sender"],
               "sig_hash": tx["sig_hash"], "tx_hash": tx["tx_hash"], "client_simulation": verdict}
        if variant == "valid":
            # The same transaction under the draft's own validation budget.
            row["client_simulation_draft_budget"] = simulate(tx["raw"], DRAFT_VERIFY_BUDGET)
        sent = send(tx["raw"])
        row.update(sent)
        if sent["accepted"] and wait:
            r = receipt(sent["hash"])
            row["included"] = r is not None
            if r is not None:
                row["receipt"] = {"status": int(r["status"], 16), "gas_used": int(r["gasUsed"], 16),
                                  "block": int(r["blockNumber"], 16), "frames": frame_gas(r)}
        else:
            row["included"] = False
        row["expected"] = expect
        out["cases"].append(row)
        out["fixtures"].append({"name": name, "variant": variant, "input": tx["input"], "raw": tx["raw"],
                                "sig_hash": tx["sig_hash"], "tx_hash": tx["tx_hash"],
                                "client": {"simulation": verdict, "accepted": sent["accepted"],
                                           "included": row["included"]}})
        print(f"{name}: {'accepted' if sent['accepted'] else sent['error']} "
              f"included={row['included']}", file=sys.stderr)
        return row

    # Fresh senders paid, under both keys.
    case("fresh sender, key 0", 0, "valid", "included")
    case("fresh sender, key 1", 1, "valid", "included")
    # The same bytes again, once included.
    replay = frames_tx(s, 0, chain_id, "valid")
    sent = send(replay["raw"])
    out["cases"].append({"name": "the first transaction again", "ticket": 0, "variant": "valid", **sent,
                         "included": False, "expected": "refused"})
    # Each copy an attacker can make of a bound transaction, before the real one.
    for variant in ("raise_fee", "other_sender", "other_kappa"):
        case(f"copy: {variant}", 2, variant, "refused")
    case("the real transaction for ticket 2", 2, "valid", "included")
    # A broken ticket and the payer's own conditions, before the real one.
    for variant in ("junk_ticket", "no_post_op", "late_deadline", "low_pay_gas"):
        case(f"refused by the payer: {variant}", 3, variant, "refused")
    case("the real transaction for ticket 3", 3, "valid", "included")

    out["payers"] = {k["payer"]: {"key": i, "balance_before_wei": before[k["payer"]]["balance"],
                                  "balance_after_wei": balance(k["payer"]),
                                  "redeemed_before": before[k["payer"]]["redeemed"],
                                  "redeemed_after": redeemed(k["payer"])}
                     for i, k in enumerate(keys)}
    out["tokens_received_by_recipient"] = erc20_balance(s["token"], DEV_ADDRESS)
    return out


SKANDHA = os.path.join(ROOT, "target", "skandha", "patched")
NODES = {"A": {"api": 14337, "ws": 14437, "p2p": 14000},
         "B": {"api": 14338, "ws": 14438, "p2p": 14001}}
# skandha's own ERC-4337 settings are not used by frames (its FRAMES.md); the
# relayer is a placeholder key that never signs.
PLACEHOLDER_ENTRY_POINT = "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108"
PLACEHOLDER_MEMPOOL = "QmcFZKUX9qoo3StwVycJTAhwdiqbEjcwNvQVK246p3z1rk"


def node_url(name):
    return f"http://127.0.0.1:{NODES[name]['api']}/rpc/"


def start_node(name, d, s, profile_on, boot_enr=None, handoff=False):
    for key in ("api", "ws", "p2p"):
        port = NODES[name][key]
        for _ in range(150):
            if port_free(port):
                break
            time.sleep(0.2)
        else:
            sys.exit(f"port {port} is busy")
    config = {
        "entryPoints": [PLACEHOLDER_ENTRY_POINT],
        "relayers": ["0x" + "01" * 32],
        "rpcEndpoint": CHAIN,
        "canonicalMempoolId": PLACEHOLDER_MEMPOOL,
        "canonicalEntryPoint": PLACEHOLDER_ENTRY_POINT,
        "supportedMempools": [{"mempoolId": PLACEHOLDER_MEMPOOL, "entryPoint": PLACEHOLDER_ENTRY_POINT}],
    }
    cfg = os.path.join(d, f"skandha-{name}.json")
    with open(cfg, "w") as f:
        json.dump(config, f, indent=2)
    n = NODES[name]
    args = ["./skandha", "node", "--configFile", cfg, "--dataDir", os.path.join(d, f"db-{name}"),
            "--api.port", str(n["api"]), "--api.wsPort", str(n["ws"]),
            "--p2p.port", str(n["p2p"]), "--p2p.host", "127.0.0.1",
            "--p2p.enrHost", "127.0.0.1", "--p2p.enrPort", str(n["p2p"]),
            "--frames.enable", "--frames.profile", PROFILE, "--frames.rpc", CHAIN,
            "--frames.name", name, "--frames.log", os.path.join(d, f"{name}.frames.jsonl")]
    if handoff:
        args.append("--frames.handoff")
    if boot_enr:
        args += ["--p2p.bootEnrs", boot_enr]
    if profile_on:
        pp = payer_profile()
        args += ["--frames.ticketIssuer", s["issuer"],
                 "--frames.ticketTemplate", f"{pp['template_length']}:{pp['template_keccak']}"]
    log_path = os.path.join(d, f"skandha-{name}.log")
    p = subprocess.Popen(args, cwd=SKANDHA, stdout=open(log_path, "w"), stderr=subprocess.STDOUT,
                         env={**os.environ, "NODE_BACKEND": "js"}, start_new_session=True)
    for _ in range(600):
        try:
            call("eth_chainId", [], node_url(name))
            break
        except Exception:
            if p.poll() is not None:
                sys.exit(f"skandha {name} exited: see {log_path}")
            time.sleep(0.2)
    else:
        sys.exit(f"skandha {name} did not answer")
    enr = None
    for _ in range(100):
        with open(log_path) as f:
            m = re.search(r"(enr:[A-Za-z0-9_\-]+)", f.read())
        if m:
            enr = m.group(1)
            break
        time.sleep(0.2)
    return p, enr, log_path


def frames_log(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def wait_peered():
    for _ in range(300):
        try:
            if call("skandha_connectedPeers", [], node_url("A")) and call("skandha_connectedPeers", [], node_url("B")):
                return
        except Exception:
            pass
        time.sleep(0.5)
    sys.exit("the two skandha nodes did not peer")


def wait_heads(d, block):
    """Until both nodes have logged a head at `block` or later: a payer a node
    still counts as busy with an included transaction is not free there yet."""
    for _ in range(100):
        if all(any(x.get("event") == "head" and x.get("head", -1) >= block
                   for x in frames_log(os.path.join(d, f"{name}.frames.jsonl"))) for name in ("A", "B")):
            return
        time.sleep(0.2)


def through_skandha(chain_id, s, d, profile_on):
    """Frame transactions to node A alone; node B hands what it admits to the client."""
    a, enr, _ = start_node("A", d, s, profile_on)
    b = None
    out = {"profile_on": profile_on, "cases": [], "fixtures": []}
    a_log = os.path.join(d, "A.frames.jsonl")
    # The node's view the profile reads, kept here as A-6 and A-4 keep it.
    used, pending = set(), {}
    try:
        b, _, _ = start_node("B", d, s, profile_on, boot_enr=enr, handoff=True)
        wait_peered()

        def case(name, ticket, variant, expect, wait=True):
            tx = frames_tx(s, ticket, chain_id, variant)
            t = s["tickets"][str(ticket)]
            payer, kappa = t["payer"].lower(), t["kappa"].lower()
            for h in list(pending):
                if call("eth_getTransactionReceipt", [h]) is not None:
                    del pending[h]
            head = call("eth_getBlockByNumber", ["latest", False])
            view = {"now": int(head["timestamp"], 16), "payer_balance": balance(payer),
                    "used": [list(u) for u in sorted(used)], "pending": list(pending.values())}
            seen = len(frames_log(a_log))
            sent = send(tx["raw"], node_url("A"))
            lines = [x for x in frames_log(a_log)[seen:] if x.get("event") == "rpc"]
            line = lines[-1] if lines else {}
            tv = line.get("ticket") or {}
            if tv.get("verdict") == "simulate" and line.get("client") != "valid":
                used.add((payer, kappa))
            if sent["accepted"]:
                pending[tx["tx_hash"]] = {"payer": payer, "kappa": kappa, "sender": tx["sender"].lower(),
                                          "nonceSeq": int(t["nonce"])}
            row = {"name": name, "ticket": ticket, "variant": variant, "hash": tx["tx_hash"], **sent,
                   "expected": expect, "node_a": {"result": line.get("result"), "ticket": line.get("ticket"),
                                                  "asked_client": "client" in line,
                                                  "client": line.get("client")}}
            if sent["accepted"] and wait:
                r = receipt(tx["tx_hash"])
                row["included"] = r is not None and int(r["status"], 16) == 1
                if r is not None:
                    wait_heads(d, int(r["blockNumber"], 16))
            else:
                row["included"] = False
            out["cases"].append(row)
            out["fixtures"].append({"name": name, "variant": variant, "input": tx["input"], "raw": tx["raw"],
                                    "sig_hash": tx["sig_hash"], "tx_hash": tx["tx_hash"],
                                    "payer": payer, "view": view, "node_a": row["node_a"],
                                    "included": row["included"]})
            print(f"skandha {'on' if profile_on else 'off'}: {name}: "
                  f"{'accepted' if sent['accepted'] else sent['error']} included={row['included']}",
                  file=sys.stderr)
            return row

        # Fresh senders paid, under both keys.
        case("fresh sender, key 0", 0, "valid", "included")
        case("fresh sender, key 1", 1, "valid", "included")
        # The same bytes again, once included.
        case("the first transaction again", 0, "valid", "refused", wait=False)
        # Each copy an attacker can make of a bound transaction, then the real one.
        for variant in ("raise_fee", "other_sender", "other_kappa"):
            case(f"copy: {variant}", 2, variant, "refused", wait=False)
        case("the real transaction for ticket 2", 2, "valid", "included")
        # A junk ticket, then the real one.
        case("junk ticket", 3, "junk_ticket", "refused", wait=False)
        case("the real transaction for ticket 3", 3, "valid", "included")
        # A valid ticket in a transaction its payer refuses for its shape, then
        # the real one: the profile refuses the first by A-9, without asking the
        # client, so it costs nothing.
        case("refused by the payer: no_post_op", 4, "no_post_op", "refused", wait=False)
        case("the real transaction for ticket 4, after one that failed", 4, "valid", "included")
        case("refused by the payer: late_deadline", 5, "late_deadline", "refused", wait=False)
        case("the real transaction for ticket 5, after one that failed", 5, "valid", "included")
        # A valid ticket in a well-shaped transaction that fails validation,
        # then the real one: under the profile the first costs the ticket (A-6).
        case("refused by the payer: low_pay_gas", 9, "low_pay_gas", "refused", wait=False)
        case("the real transaction for ticket 9, after one that failed", 9, "valid",
             "refused with the profile, included without")
        # Two spends through one payer at once: the draft holds a payer that is
        # not the canonical paymaster to one pending transaction.
        case("first of two at once through payer 0", 6, "valid", "included", wait=False)
        case("second of two at once through payer 0", 8, "valid", "refused", wait=False)
        r = receipt(out["cases"][-2]["hash"], timeout=30)
        out["cases"][-2]["included"] = r is not None and int(r["status"], 16) == 1
        out["fixtures"][-2]["included"] = out["cases"][-2]["included"]
        # Both nodes must see the block that included it before the payer is free.
        if r is not None:
            wait_heads(d, int(r["blockNumber"], 16))
        case("the second again, once the first is included", 8, "valid", "included")
        time.sleep(3)
    finally:
        for p in (b, a):
            if p:
                stop(p)
    out["logs"] = {name: frames_log(os.path.join(d, f"{name}.frames.jsonl")) for name in ("A", "B")}
    return out


def payer_codes(s):
    return {k["payer"].lower(): call("eth_getCode", [k["payer"], "latest"]) for k in s["keys"].values()}


def first_line(cmd, cwd=ROOT):
    return run(cmd, cwd=cwd).splitlines()[0]


def patch_digests(folder):
    return {p: "sha256:" + sha256_file(os.path.join(folder, p)) for p in sorted(os.listdir(folder))}


def summary(r):
    """What a run through skandha showed, case by case, and what each node asked its client."""
    logs = r["logs"]
    asked = {n: sum(1 for x in logs[n] if x.get("event") in ("rpc", "gossip") and "client" in x) for n in logs}
    return {
        "cases": [{"name": c["name"], "variant": c["variant"], "expected": c["expected"],
                   "node_a_result": c["node_a"]["result"], "node_a_asked_client": c["node_a"]["asked_client"],
                   "node_a_ticket": c["node_a"]["ticket"], "included": c["included"]} for c in r["cases"]],
        "client_asked": asked,
        "node_a_results": dict(sorted(collections.Counter(
            x.get("result") for x in logs["A"] if x.get("event") == "rpc").items())),
        "relayed_by_a": sum(1 for x in logs["A"] if x.get("event") == "relay"),
        "admitted_by_gossip_at_b": sum(1 for x in logs["B"] if x.get("event") == "gossip" and x.get("result") == "ok"),
        "handed_off_by_b": sum(1 for x in logs["B"] if x.get("event") == "handoff"),
        "handoffs_the_client_took": sum(1 for x in logs["B"] if x.get("event") == "handoff" and x.get("agrees")),
    }


def keys_of(s, codes=None):
    out = []
    for k in s["keys"].values():
        key = {"chi": k["chi"], "pk": k["pk"], "payer": k["payer"].lower(), "start": int(s["window_start"]),
               "end": int(s["window_end"]), "denomination": str(s["denomination"])}
        if codes is not None:
            key["payer_code"] = codes[k["payer"].lower()]
        out.append(key)
    return out


def write(path, body):
    with open(path, "w") as f:
        json.dump(body, f, indent=2)
        f.write("\n")
    print("wrote", os.path.relpath(path, ROOT), file=sys.stderr)


def source():
    """The commit a part runs at, and whether the tree had changes then."""
    return {"commit": run(["git", "rev-parse", "HEAD"]),
            "uncommitted_changes": run(["git", "status", "--porcelain", "--", ".", ":!results",
                                        ":!vectors/frames-run.json"]) != "",
            "date": datetime.date.today().isoformat()}


def write_outputs(results):
    """results/phase-4/ and vectors/frames-run.json, from a run of all three parts."""
    sources = {results[k]["source"]["commit"] for k in ("direct", "skandha-off", "skandha-on")}
    if len(sources) != 1:
        sys.exit(f"the parts ran at different commits {sorted(sources)}: run all three again")
    src = results["direct"]["source"]
    commit = src["commit"]
    dirty = any(results[k]["source"]["uncommitted_changes"] for k in ("direct", "skandha-off", "skandha-on"))
    date = src["date"]
    toolchain = {
        "forge": first_line(["forge", "--version"]),
        "solc": "0.8.28",
        "rustc": run(["rustc", "--version"]),
        "node": run(["node", "--version"]),
        "bun": run(["bun", "--version"]),
        "ethrex": f"https://github.com/lambdaclass/ethrex at {ETHREX_COMMIT}",
        "ethrex_patches": patch_digests(os.path.join(HERE, "patches")),
        "skandha": "https://github.com/4w44h9jckz-boop/skandha at 0ebb0c1c0609fc487b50ebe7d8dcdb1bb8d0ef33",
        "skandha_patches": patch_digests(os.path.join(ROOT, "skandha", "patches")),
    }
    command = ("python3 frames/run.py all (after frames/setup.sh, skandha/setup.sh and "
               "cargo build --release -p ticket-tool)")
    inp = ("a fresh local ethrex chain per part (dev mode, chain id 9, the client's Hegota genesis with two "
           f"development accounts and a {BLOCK_GAS_LIMIT:,} gas block, validation budget {VERIFY_BUDGET:,} by "
           "its flag); contracts/script/Phase4.s.sol:Setup: the issuer, two keys of four-of-four committees "
           "from two registrants, one frames payer each topped up to 0.04 ether, sixteen fresh senders with "
           "100 DEMO each and no ether, sixteen slot-mode tickets answered; frame transactions built by "
           "ticket-tool frames-tx with frame limits " + json.dumps(LIMITS))

    def head():
        return {"phase": 4, "date": date, "commit": commit, "uncommitted_changes": dirty, "command": command,
                "input": inp, "toolchain": toolchain}

    d = results["direct"]
    write(os.path.join(OUT, "direct.json"), {
        **head(),
        "part": "frame transactions sent to the client alone",
        "validation_budget": {"node_flag": VERIFY_BUDGET, "draft_max_verify_gas": DRAFT_VERIFY_BUDGET},
        "setup_gas_used": d["setup"]["gas_used"],
        "cases": [{k: c.get(k) for k in ("name", "variant", "expected", "accepted", "error", "included")}
                  | {"client_simulation": (c["client_simulation"].get("violation") or "valid")
                     if "client_simulation" in c else None,
                     "client_simulation_at_draft_budget": (c.get("client_simulation_draft_budget") or {})
                     .get("violation"),
                     "gas_used": (c.get("receipt") or {}).get("gas_used"),
                     "frames": (c.get("receipt") or {}).get("frames")}
                  for c in d["cases"]],
        "frame_order": ["proof (sender)", "proof (kappa)", "expiry verifier", "only_verify (sender)",
                        "pay (payer)", "transfer (sender)", "post-op (payer)"],
        "payers": d["payers"],
        "tokens_received_by_recipient": str(d["tokens_received_by_recipient"]),
    })
    write(os.path.join(OUT, "skandha.json"), {
        **head(),
        "part": ("two skandha nodes: transactions sent to node A alone over JSON-RPC; A relays what it "
                 "admits to B over gossipsub; B hands what it admits to the client"),
        "without_profile": summary(results["skandha-off"]),
        "with_profile": summary(results["skandha-on"]),
    })
    on = results["skandha-on"]
    pp = payer_profile()
    write(os.path.join(ROOT, "vectors", "frames-run.json"), {
        "description": ("Phase 4's frame transactions, checked offline. client: the transactions sent to the "
                        "client alone, with its verdicts. admission: the transactions sent to skandha node A "
                        "with the frames admission profile on, each with the view the profile read and node "
                        "A's verdict. Every transaction is rebuilt from its input by ticket-tool frames-tx."),
        "source": {"commit": commit, "uncommitted_changes": dirty, "command": command, "date": date},
        "profile": PROFILE,
        "chain_id": 9,
        "proof_mode": 4,
        "secp256k1_verifier": "0x0000000000000000000000000000000000000012",
        "payer_template": {"length": pp["template_length"], "keccak": pp["template_keccak"]},
        "client": {"keys": keys_of(d["setup"], d["payer_codes"]), "transactions": d["fixtures"]},
        "admission": {"issuer": on["setup"]["issuer"].lower(),
                      "init_code_hash_frames": on["setup"]["init_code_hash_frames"],
                      "keys": keys_of(on["setup"], on["payer_codes"]),
                      "transactions": on["fixtures"]},
    })


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which not in ("all", "direct", "skandha", "write"):
        sys.exit("usage: frames/run.py [all | direct | skandha | write]")
    if not os.path.exists(ETHREX):
        sys.exit("run frames/setup.sh first: the client is not built")
    if not os.path.exists(TOOL):
        sys.exit("run cargo build --release -p ticket-tool first")
    os.makedirs(OUT, exist_ok=True)
    # A run of one part keeps the other parts' last results.
    results = {}
    if os.path.exists(os.path.join(RAW, "run.json")):
        with open(os.path.join(RAW, "run.json")) as f:
            results = json.load(f)
    if which in ("direct", "all"):
        src = source()
        p, chain_id, d = start_chain("direct")
        try:
            s = setup(chain_id)
            results["direct"] = direct(chain_id, s)
            results["direct"]["setup"] = s
            results["direct"]["payer_codes"] = payer_codes(s)
            results["direct"]["source"] = src
        finally:
            stop(p)
    if which in ("skandha", "all"):
        if not os.path.exists(os.path.join(SKANDHA, "skandha")):
            sys.exit("run skandha/setup.sh first: skandha is not built")
        for on in (False, True):
            name = "skandha-on" if on else "skandha-off"
            src = source()
            p, chain_id, d = start_chain(name)
            try:
                s = setup(chain_id)
                results[name] = through_skandha(chain_id, s, d, on)
                results[name]["setup"] = s
                results[name]["payer_codes"] = payer_codes(s)
                results[name]["source"] = src
            finally:
                stop(p)
    with open(os.path.join(RAW, "run.json"), "w") as f:
        json.dump(results, f, indent=2)
    print("wrote target/phase-4/run.json", file=sys.stderr)
    if all(k in results for k in ("direct", "skandha-off", "skandha-on")):
        write_outputs(results)


if __name__ == "__main__":
    main()
