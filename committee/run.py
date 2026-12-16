#!/usr/bin/env python3
"""Runs Phase 5: one key, three committees, both routes, expiry, and a read.

Starts a fresh anvil (Prague, a block a second) for the ERC-4337 route and a
fresh local ethrex (frames/setup.sh) for the frames route, and registers the
same public key on both: the key generation's, which every reshare keeps.
Then, for each of three committees, a key generation among four and reshares
to five and to seven (`ticket_issuer::dkg`):

1. starts the issuer daemon (`ticket-issuerd`) for that committee, watching
   both chains;
2. buys slot-mode tickets on both routes, which the daemon answers;
3. stops the daemon, refills the payers, and spends one ticket per route.

The second committee has a member that answers wrongly, which the daemon
blames. The daemon refuses one buyer by policy throughout: that request is
expired after B blocks, the buyer refunded and the bond burned. A second key
under the same public key, whose bond is one burn, is never answered: once
expired, it sells no more. After the last reshare, the other ticket of each
committee is spent on each route, and the first committee, started again,
answers a new purchase that is then spent: its old shares still sign.

Last, the read: two read tickets under the key, naming the read server, and
one naming another server, are bought and answered like any other. The read
server (`ticket-read serve`) answers a private read of the chain's accounts
for a ticket, and refuses forged, misbound, spent, misdirected and gas
tickets.

Writes target/phase-5/run.json, and with `write` (or at the end of `all`)
results/phase-5/ and vectors/phase5-run.json.

Needs frames/setup.sh (the client), and
`cargo build --release -p ticket-tool -p ticket-issuer -p ticket-read
-p ticket-vectors`. Local chains only.
Run from anywhere: python3 committee/run.py [all|run|write]
"""
import datetime
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CONTRACTS = os.path.join(ROOT, "contracts")
RAW = os.path.join(ROOT, "target", "phase-5")
OUT = os.path.join(ROOT, "results", "phase-5")
BIN = os.path.join(ROOT, "target", "release")
TOOL = os.path.join(BIN, "ticket-tool")
ISSUERD = os.path.join(BIN, "ticket-issuerd")
READ = os.path.join(BIN, "ticket-read")
VECTORS = os.path.join(BIN, "ticket-vectors")

_spec = importlib.util.spec_from_file_location("frames_run", os.path.join(ROOT, "frames", "run.py"))
frames = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(frames)
frames.RAW = RAW

ANVIL_PORT = 8549
ANVIL = f"http://127.0.0.1:{ANVIL_PORT}"
ETHREX = frames.CHAIN
READ_PORT = 18600
READ_URL = f"http://127.0.0.1:{READ_PORT}"
# anvil's development keys, and the same accounts funded in the ethrex genesis.
DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEV_ADDRESS = frames.DEV_ADDRESS
# The daemon's poster: anvil's second account, funded on both chains.
POSTER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
# The buyer the committee refuses by policy: anvil's fifth account.
REFUSED_KEY = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
REFUSED_ADDRESS = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"
WALLET_SEED = "0x" + hashlib.sha256(b"eth-blind-gas phase 5: the wallet's seed").hexdigest()
READ_SERVER = "0x" + hashlib.sha256(b"eth-blind-gas phase 5: the read server").hexdigest()[:40]
OTHER_SERVER = "0x" + hashlib.sha256(b"eth-blind-gas phase 5: another read server").hexdigest()[:40]
# The committee's history: a key generation among four, then reshares to five
# and to seven, each N:ROUND:SEED. The first step fixes the key.
STEPS = ["4:1:71", "5:2:72", "7:3:73"]
HISTORIES = ["/".join(STEPS[: i + 1]) for i in range(len(STEPS))]
KEYGEN = ["4", "1", "71"]
# The member of the second committee that answers wrongly.
FAULTY = {1: [1]}
BATCH_MAX, BATCH_WAIT_MS, POLL_MS = 16, 2000, 250
# Key-mode tickets bought at once under the last committee, to see a full batch.
BURST = 16

# Event topics, set when the run starts.
BOUGHT = ANSWERED = None


def keccak_topic(sig):
    out = run(["cast", "keccak", sig])
    return out.strip()


def run(cmd, cwd=ROOT, env=None):
    return frames.run(cmd, cwd=cwd, env=env)


def rpc(url, method, params):
    return frames.rpc(method, params, url)


def call(url, method, params):
    return frames.call(method, params, url)


def decode(out, types):
    """ABI-decodes ticket-tool's output: 'word' or 'bytes' per item."""
    data = bytes.fromhex(out.strip()[2:])
    vals = []
    for i, t in enumerate(types):
        head = data[32 * i: 32 * i + 32]
        if t == "word":
            vals.append("0x" + head.hex())
        else:
            off = int.from_bytes(head, "big")
            n = int.from_bytes(data[off: off + 32], "big")
            vals.append("0x" + data[off + 32: off + 32 + n].hex())
    return vals


def addr_of_word(w):
    return "0x" + w[-40:]


def word32(x):
    return "0x" + format(x, "064x")


def source():
    return {"commit": run(["git", "rev-parse", "HEAD"]),
            "uncommitted_changes": run(["git", "status", "--porcelain", "--", ".", ":!results",
                                        ":!vectors/phase5-run.json"]) != "",
            "date": datetime.date.today().isoformat()}


# ---------------------------------------------------------------------------
# Chains
# ---------------------------------------------------------------------------

def start_anvil():
    for _ in range(150):
        if frames.port_free(ANVIL_PORT):
            break
        time.sleep(0.2)
    else:
        sys.exit(f"port {ANVIL_PORT} is busy")
    log = open(os.path.join(RAW, "anvil.log"), "w")
    p = subprocess.Popen(["anvil", "--hardfork", "prague", "--port", str(ANVIL_PORT), "--block-time", "1"],
                         stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    frames.wait_rpc(ANVIL)
    return p


def setup_anvil(pk):
    env = dict(os.environ, PK=pk)
    run(["forge", "script", "script/Phase5.s.sol:Anvil", "--rpc-url", ANVIL, "--broadcast", "--slow"],
        cwd=CONTRACTS, env=env)
    with open(os.path.join(RAW, "anvil.json")) as f:
        s = json.load(f)
    s["chain_id"] = 31337
    s["from_block"] = int(call(ANVIL, "eth_blockNumber", []), 16)
    return s


def setup_ethrex(pk, chain_id):
    env = dict(os.environ, CHAIN_ID=str(chain_id), PK=pk, FRAMES_INITCODE=frames.payer_profile()["initcode"])
    run(["forge", "script", "script/Phase5.s.sol:Frames", "--rpc-url", ETHREX, "--broadcast", "--slow",
         "--skip-simulation", "--gas-estimate-multiplier", str(frames.GAS_ESTIMATE_MULTIPLIER)],
        cwd=CONTRACTS, env=env)
    with open(os.path.join(RAW, "frames.json")) as f:
        s = json.load(f)
    s["chain_id"] = chain_id
    s["from_block"] = int(call(ETHREX, "eth_blockNumber", []), 16)
    return s


def cast_send(url, key, to, sig, args, value=None, gas=None):
    cmd = ["cast", "send", "--rpc-url", url, "--private-key", key, "--json", to, sig, *args]
    if value is not None:
        cmd += ["--value", str(value)]
    if gas is not None:
        cmd += ["--gas-limit", str(gas)]
    r = json.loads(run(cmd))
    if int(r["status"], 16) != 1:
        sys.exit(f"{sig} failed on {url}")
    return r


def key_of(url, issuer, chi):
    """keyOf(chi): registrant, start, end, D, f, bond, pot, issued, stopped."""
    out = call(url, "eth_call", [{"to": issuer, "data": "0x" + run(["cast", "calldata", "keyOf(bytes32)", chi])[2:]},
                                 "latest"])
    w = [int(out[2 + 64 * i: 2 + 64 * (i + 1)], 16) for i in range(9)]
    return {"bond": w[5], "pot": w[6], "issued": w[7], "stopped": bool(w[8])}


def balance(url, who, block="latest"):
    return int(call(url, "eth_getBalance", [who, block]), 16)


# ---------------------------------------------------------------------------
# The wallet
# ---------------------------------------------------------------------------

class Wallet:
    """Requests and tickets, through ticket-tool, with the wallet's counters."""

    def __init__(self):
        self.index = {}

    def request(self, chi, payer, mode, sender=None, nonce=0):
        k = (chi, payer.lower(), mode)
        i = self.index.get(k, 0)
        self.index[k] = i + 1
        s_arg, n_arg = ("0x", "0x") if mode == 1 else (sender, word32(nonce))
        out = run([TOOL, "request", WALLET_SEED, chi, payer, str(mode), str(i), s_arg, n_arg])
        kappa_secret, kappa, rho, req, m = decode(out, ["word", "word", "word", "bytes", "bytes"])
        return {"chi": chi, "payer": payer, "mode": mode, "index": i, "sender": sender, "nonce": nonce,
                "kappa_secret": kappa_secret, "kappa": addr_of_word(kappa), "rho": rho, "request": req, "m": m}

    def finish(self, t):
        s_arg, n_arg = ("0x", "0x") if t["mode"] == 1 else (t["sender"], word32(t["nonce"]))
        out = run([TOOL, "finish", *KEYGEN, WALLET_SEED, t["chi"], t["payer"], str(t["mode"]), str(t["index"]),
                   s_arg, n_arg, t["response"]])
        t["sigma"], t["pay"] = decode(out, ["bytes", "bytes"])
        return t


def buy(url, s, t, key=DEV_KEY, chi=None):
    """Buys a ticket's request; returns the purchase's id."""
    chi = chi or s["chi"]
    price = int(s["denomination"]) + int(s["fee"])
    r = cast_send(url, key, s["issuer"], "buy(bytes32,bytes)", [chi, t["request"]], value=price,
                  gas=2_000_000 if url == ETHREX else None)
    for log in r["logs"]:
        if log["topics"][0] == BOUGHT:
            t["id"] = int(log["topics"][1], 16)
            t["bought_block"] = int(r["blockNumber"], 16)
            t["buy_tx"] = r["transactionHash"]
            return t["id"]
    sys.exit("no Bought log")


def responses(url, s, ids, timeout=90):
    """Waits for the Answered log of each id; returns id -> response."""
    want = set(ids)
    got = {}
    t0 = time.time()
    while want - set(got) and time.time() - t0 < timeout:
        logs = call(url, "eth_getLogs", [{"fromBlock": hex(s["from_block"]), "toBlock": "latest",
                                          "address": s["issuer"], "topics": [ANSWERED]}])
        for log in logs:
            i = int(log["topics"][1], 16)
            if i in want:
                data = bytes.fromhex(log["data"][2:])
                n = int.from_bytes(data[32:64], "big")
                got[i] = "0x" + data[64: 64 + n].hex()
        time.sleep(0.5)
    missing = want - set(got)
    if missing:
        sys.exit(f"no answer on {url} for {sorted(missing)}")
    return got


# ---------------------------------------------------------------------------
# The daemon
# ---------------------------------------------------------------------------

def start_daemon(name, history, an, fr, faulty=()):
    cfg = {
        "history": history,
        "chains": [
            {"name": "anvil", "rpc": ANVIL, "chain_id": an["chain_id"], "issuer": an["issuer"],
             "chis": [an["chi"]], "from_block": an["from_block"]},
            {"name": "ethrex", "rpc": ETHREX, "chain_id": fr["chain_id"], "issuer": fr["issuer"],
             "chis": [fr["chi"]], "from_block": fr["from_block"]},
        ],
        "batch_max": BATCH_MAX, "batch_wait_ms": BATCH_WAIT_MS, "poll_ms": POLL_MS,
        "faulty": list(faulty), "refuse_buyers": [REFUSED_ADDRESS],
        "log": os.path.join(RAW, f"daemon-{name}.jsonl"),
    }
    path = os.path.join(RAW, f"daemon-{name}.json")
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
    env = dict(os.environ, POSTER_KEY=POSTER_KEY)
    p = subprocess.Popen([ISSUERD, path], env=env, start_new_session=True,
                         stdout=open(os.path.join(RAW, f"daemon-{name}.out"), "w"), stderr=subprocess.STDOUT)
    # Wait for its start line: the replay of the committee's history.
    for _ in range(600):
        if os.path.exists(cfg["log"]) and os.path.getsize(cfg["log"]) > 0:
            break
        if p.poll() is not None:
            sys.exit(f"the daemon stopped: see target/phase-5/daemon-{name}.out")
        time.sleep(0.1)
    return p, cfg["log"]


def daemon_events(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


# ---------------------------------------------------------------------------
# Spending
# ---------------------------------------------------------------------------

def spend_4337(an, tickets):
    """Spends ERC-4337 tickets through contracts/script/Phase5.s.sol:Spend4337."""
    spec = {"entry_point": an["entry_point"], "delegate": an["delegate"], "token": an["token"],
            "recipient": DEV_ADDRESS, "count": len(tickets),
            "spends": [{"sender_key": word32(int(t["sender_key"])), "nonce": t["nonce"], "payer": t["payer"],
                        "pay": t["pay"], "kappa_secret": t["kappa_secret"]} for t in tickets]}
    with open(os.path.join(RAW, "spend-4337.json"), "w") as f:
        json.dump(spec, f, indent=2)
    # forge's estimate for the bundle is below what EntryPoint requires for the
    # operation's own limits, which it then refuses as "AA95 out of gas".
    run(["forge", "script", "script/Phase5.s.sol:Spend4337", "--rpc-url", ANVIL, "--broadcast", "--slow",
         "--gas-estimate-multiplier", "300"], cwd=CONTRACTS)
    with open(os.path.join(CONTRACTS, "broadcast", "Phase5.s.sol", "31337", "run-latest.json")) as f:
        b = json.load(f)
    out = []
    handled = keccak_topic("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
    for t, r in zip(tickets, b["receipts"]):
        ok = int(r["status"], 16) == 1
        ev = [log for log in r["logs"] if log["topics"][0] == handled]
        # UserOperationEvent's data: nonce, success, actualGasCost, actualGasUsed.
        success = bool(ev) and int(ev[0]["data"][66:130], 16) == 1
        out.append({"route": "erc-4337", "ticket_id": t["id"], "committee": t["committee"], "sender": t["sender"],
                    "tx": r["transactionHash"], "status": int(r["status"], 16), "gas_used": int(r["gasUsed"], 16),
                    "operation_succeeded": ok and success,
                    "paymaster": ev[0]["topics"][3] if ev else None})
    return out


def spend_frames(fr, t):
    fs = {"tickets": {"0": {"sender_secret": str(int(t["sender_key"])), "nonce": t["nonce"], "payer": t["payer"],
                            "pay": t["pay"], "kappa_secret": t["kappa_secret"]}},
          "until": fr["until"], "token": fr["token"], "denomination": fr["denomination"]}
    tx = frames.frames_tx(fs, 0, fr["chain_id"])
    sent = frames.send(tx["raw"])
    row = {"route": "frames", "ticket_id": t["id"], "committee": t["committee"], "sender": tx["sender"],
           "tx_hash": tx["tx_hash"], "accepted": sent["accepted"]}
    if sent["accepted"]:
        r = frames.receipt(sent["hash"])
        row["included"] = r is not None
        if r is not None:
            row.update({"status": int(r["status"], 16), "gas_used": int(r["gasUsed"], 16),
                        "frames": frames.frame_gas(r)})
    else:
        row["error"] = sent["error"]
        row["included"] = False
    row["fixture"] = {"input": tx["input"], "raw": tx["raw"], "sig_hash": tx["sig_hash"], "tx_hash": tx["tx_hash"]}
    return row


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------

def the_run():
    global BOUGHT, ANSWERED
    BOUGHT = keccak_topic("Bought(uint256,bytes32,address,bytes)")
    ANSWERED = keccak_topic("Answered(uint256,bytes32,bytes)")
    src = source()
    os.makedirs(RAW, exist_ok=True)
    pk = decode(run([TOOL, "keygen", *KEYGEN]), ["bytes", "word"])[0]
    anvil = start_anvil()
    eth, chain_id, _ = frames.start_chain("ethrex")
    procs = [anvil, eth]
    try:
        an = setup_anvil(pk)
        fr = setup_ethrex(pk, chain_id)
        res = {"source": src, "pk": pk, "histories": HISTORIES, "anvil": an, "ethrex": fr,
               "epochs": [], "spends": [], "tickets": []}
        wallet = Wallet()
        held = []  # one ticket per route per committee, spent after the last reshare

        def gas_ticket(route, i, committee):
            s = an if route == "erc-4337" else fr
            sender = s["senders"][str(i)]
            t = wallet.request(s["chi"], s["payer"], 2, sender["address"], 0)
            t.update({"route": route, "sender_key": sender["key"], "committee": committee})
            buy(ANVIL if route == "erc-4337" else ETHREX, s, t)
            return t

        for e, history in enumerate(HISTORIES):
            p, log = start_daemon(f"committee-{e + 1}", history, an, fr, FAULTY.get(e, ()))
            procs.append(p)
            epoch = {"committee": e + 1, "history": history, "faulty": FAULTY.get(e, [])}
            ts = [gas_ticket(r, 2 * e + j, e + 1) for r in ("erc-4337", "frames") for j in (0, 1)]
            extra = []
            if e == 0:
                # A buyer the committee refuses, and a purchase under the
                # small key, which no committee watches.
                refused = wallet.request(an["chi"], an["payer"], 1)
                buy(ANVIL, an, refused, key=REFUSED_KEY)
                small = wallet.request(an["chi_small"], an["payer"], 1)
                buy(ANVIL, an, small, chi=an["chi_small"])
                epoch["refused_purchase"] = refused["id"]
                epoch["small_key_purchase"] = small["id"]
            if e == 2:
                # Read tickets: two for the read server, one for another.
                for payer, label in ((READ_SERVER, "read"), (READ_SERVER, "read"), (OTHER_SERVER, "other_server")):
                    t = wallet.request(an["chi"], payer, 1)
                    t.update({"route": label, "committee": e + 1})
                    buy(ANVIL, an, t)
                    extra.append(t)
                # A burst of key-mode tickets bought at once, for a full batch.
                burst = []
                for _ in range(BURST):
                    t = wallet.request(an["chi"], an["payer"], 1)
                    t.update({"route": "burst", "committee": e + 1})
                    burst.append(t)
                price = int(an["denomination"]) + int(an["fee"])
                nonce = int(call(ANVIL, "eth_getTransactionCount", [DEV_ADDRESS, "pending"]), 16)
                hashes = [run(["cast", "send", "--async", "--rpc-url", ANVIL, "--private-key", DEV_KEY,
                               "--nonce", str(nonce + i), "--gas-limit", "500000", an["issuer"],
                               "buy(bytes32,bytes)", an["chi"], t["request"], "--value", str(price)])
                          for i, t in enumerate(burst)]
                for t, h in zip(burst, hashes):
                    r = None
                    for _ in range(120):
                        r = call(ANVIL, "eth_getTransactionReceipt", [h.strip()])
                        if r:
                            break
                        time.sleep(0.25)
                    t["id"] = next(int(lg["topics"][1], 16) for lg in r["logs"] if lg["topics"][0] == BOUGHT)
                    t["bought_block"] = int(r["blockNumber"], 16)
                extra.extend(burst)
            an_ids = [t["id"] for t in ts + extra if t["route"] != "frames"]
            fr_ids = [t["id"] for t in ts if t["route"] == "frames"]
            got = responses(ANVIL, an, an_ids)
            got_fr = responses(ETHREX, fr, fr_ids)
            frames.stop(p)
            procs.remove(p)
            for t in ts + extra:
                t["response"] = (got_fr if t["route"] == "frames" else got)[t["id"]]
                wallet.finish(t)
            epoch["events"] = daemon_events(log)
            if e == 0:
                epoch["expiry"] = exercise_expiry(an, epoch)
            cast_send(ANVIL, DEV_KEY, an["issuer"], "topUp(address)", [an["payer"]])
            cast_send(ETHREX, DEV_KEY, fr["issuer"], "topUp(address)", [fr["payer"]], gas=500_000)
            # One ticket per route now; the other after the last reshare.
            res["spends"] += spend_4337(an, [ts[0]])
            res["spends"].append(spend_frames(fr, ts[2]))
            held += [ts[1], ts[3]]
            res["tickets"] += ts + extra
            res["epochs"].append(epoch)
            print(f"committee {e + 1}: {len(ts) + len(extra)} tickets answered", file=sys.stderr)

        # After the last reshare: every committee's other ticket.
        cast_send(ANVIL, DEV_KEY, an["issuer"], "topUp(address)", [an["payer"]])
        res["spends"] += [dict(x, after_last_reshare=True)
                          for x in spend_4337(an, [t for t in held if t["route"] == "erc-4337"])]
        for t in held:
            if t["route"] == "frames":
                res["spends"].append(dict(spend_frames(fr, t), after_last_reshare=True))

        # The first committee again, after the handoff to the third.
        p, log = start_daemon("old-committee", HISTORIES[0], an, fr)
        procs.append(p)
        old = [gas_ticket("erc-4337", 6, 1), gas_ticket("frames", 6, 1)]
        for t in old:
            t["old_committee_after_handoff"] = True
        got = responses(ANVIL, an, [old[0]["id"]])
        got_fr = responses(ETHREX, fr, [old[1]["id"]])
        frames.stop(p)
        procs.remove(p)
        old[0]["response"], old[1]["response"] = got[old[0]["id"]], got_fr[old[1]["id"]]
        for t in old:
            wallet.finish(t)
        res["old_committee"] = {"events": daemon_events(log)}
        cast_send(ANVIL, DEV_KEY, an["issuer"], "topUp(address)", [an["payer"]])
        res["spends"] += [dict(x, old_committee_after_handoff=True) for x in spend_4337(an, [old[0]])]
        res["spends"].append(dict(spend_frames(fr, old[1]), old_committee_after_handoff=True))
        res["tickets"] += old

        res["read"] = the_read(an, [t for t in res["tickets"] if t["route"] in ("read", "other_server")],
                               [t for t in res["tickets"] if t["route"] == "erc-4337"][0], procs)
        res["purchases"] = purchase_shapes(an, res["tickets"])
        res["payers"] = {
            "erc-4337": {"key": key_of(ANVIL, an["issuer"], an["chi"]),
                         "small_key": key_of(ANVIL, an["issuer"], an["chi_small"])},
            "frames": {"key": key_of(ETHREX, fr["issuer"], fr["chi"]), "redeemed": frames.redeemed(fr["payer"])},
        }
        return res
    finally:
        if os.environ.get("KEEP_CHAINS"):
            print(f"KEEP_CHAINS: left running: {[p.pid for p in procs]}", file=sys.stderr)
        else:
            for p in procs:
                frames.stop(p)


def exercise_expiry(an, epoch):
    """B blocks after the refused purchase, anyone expires it; then the small key."""
    out = {}
    rid, sid = epoch["refused_purchase"], epoch["small_key_purchase"]
    call(ANVIL, "anvil_mine", [hex(int(an["expiry"]) + 1)])
    for name, chi, pid, buyer in (("refused_buyer", an["chi"], rid, REFUSED_ADDRESS),
                                  ("small_key", an["chi_small"], sid, DEV_ADDRESS)):
        k0 = key_of(ANVIL, an["issuer"], chi)
        b0 = balance(ANVIL, buyer)
        # Each expiry is sent by an account other than the buyer, so the
        # buyer's balance moves by the refund alone.
        r = cast_send(ANVIL, POSTER_KEY if name == "small_key" else DEV_KEY, an["issuer"], "expire(uint256)",
                      [str(pid)])
        k1 = key_of(ANVIL, an["issuer"], chi)
        b1 = balance(ANVIL, buyer)
        out[name] = {"purchase": pid, "tx": r["transactionHash"], "gas_used": int(r["gasUsed"], 16),
                     "buyer_balance_change_wei": b1 - b0, "bond_before_wei": k0["bond"], "bond_after_wei": k1["bond"],
                     "burned_wei": k0["bond"] - k1["bond"]}
    # A purchase under the small key, now unbonded.
    t = Wallet().request(an["chi_small"], an["payer"], 1)
    price = int(an["denomination"]) + int(an["fee"])
    data = run(["cast", "calldata", "buy(bytes32,bytes)", an["chi_small"], t["request"]])
    r = rpc(ANVIL, "eth_call", [{"from": DEV_ADDRESS, "to": an["issuer"], "data": data, "value": hex(price)},
                                "latest"])
    err = r.get("error", {})
    sel = keccak_topic("KeyUnbonded(bytes32)")[:10]
    out["small_key_after"] = {"buy_reverts": "error" in r, "revert_data": err.get("data"),
                              "is_key_unbonded": str(err.get("data", "")).startswith(sel)}
    out["expected_refund_wei"] = int(an["denomination"]) + int(an["fee"])
    out["burn_wei"] = int(an["burn"])
    return out


def the_read(an, reads, gas, procs):
    """The read server, its table from anvil's accounts, and the reads."""
    block = int(call(ANVIL, "eth_blockNumber", []), 16)
    addresses = list(dict.fromkeys(
        [a.lower() for a in call(ANVIL, "eth_accounts", [])]
        + [s["address"].lower() for s in an["senders"].values()]))
    table = [{"address": a, "balance": str(balance(ANVIL, a, hex(block))),
              "nonce": int(call(ANVIL, "eth_getTransactionCount", [a, hex(block)]), 16)} for a in addresses]
    cfg = {"port": READ_PORT, "chi": an["chi"], "address": READ_SERVER, "pk": an["pk"], "table": table,
           "cols": 16, "per_bucket": 8, "block": block, "log": os.path.join(RAW, "read-server.jsonl")}
    path = os.path.join(RAW, "read-server.json")
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
    p = subprocess.Popen([READ, "serve", path], start_new_session=True,
                         stdout=open(os.path.join(RAW, "read-server.out"), "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    for _ in range(100):
        if not frames.port_free(READ_PORT):
            break
        time.sleep(0.1)
    mine, second, other = reads[0], reads[1], reads[2]
    target = DEV_ADDRESS.lower()
    second_target = an["senders"]["0"]["address"].lower()

    def read(name, t, address, variant="valid", pay=None, expect="answered"):
        out = json.loads(run([READ, "read", READ_URL, address, pay or t["pay"], t["kappa_secret"], variant]))
        out["name"] = name
        out["expected"] = expect
        if out.get("verdict") == "answered":
            out["node"] = {"balance": str(balance(ANVIL, address, hex(block))),
                           "nonce": int(call(ANVIL, "eth_getTransactionCount", [address, hex(block)]), 16)}
            acc = out["account"]
            out["matches_node"] = acc["balance"] == out["node"]["balance"] and acc["nonce"] == out["node"]["nonce"]
        print(f"read {name}: {out.get('verdict')} {out.get('refusal') or ''}", file=sys.stderr)
        return out

    cases = [
        read("a forged ticket, the read ticket's kappa", mine, target, "forged", expect="ErrReadNotForThisServer"),
        read("kappa's signature over another query", mine, target, "other_query", expect="ErrReadBinding"),
        read("the read: the buyer's own account", mine, target),
        read("the same ticket again", mine, target, "replay", expect="ErrReadSpent"),
        read("a ticket naming another server", other, target, expect="ErrReadNotForThisServer"),
        read("a gas ticket", gas, target, expect="ErrReadNotKeyMode"),
        read("the second read ticket: a sender's account", second, second_target),
    ]
    frames.stop(p)
    procs.remove(p)
    return {"block": block, "table_accounts": len(table), "server": READ_SERVER, "cases": cases,
            "server_log": daemon_events(cfg["log"]),
            "tickets": [{"id": t["id"], "payer": t["payer"], "kappa": t["kappa"], "pay": t["pay"],
                         "committee": t["committee"]} for t in reads]}


def purchase_shapes(an, tickets):
    """What a purchase shows on chain, for a gas ticket and a read ticket."""
    rows = []
    for t in tickets:
        if t["route"] not in ("erc-4337", "read", "other_server", "burst") or "buy_tx" not in t:
            continue
        tx = call(ANVIL, "eth_getTransactionByHash", [t["buy_tx"]])
        rows.append({"kind": "read" if t["route"] in ("read", "other_server") else "gas",
                     "input_bytes": (len(tx["input"]) - 2) // 2, "value_wei": int(tx["value"], 16),
                     "to": tx["to"], "selector": tx["input"][:10]})
    kinds = {}
    for r in rows:
        kinds.setdefault(r["kind"], set()).add((r["input_bytes"], r["value_wei"], r["to"].lower(), r["selector"]))
    return {"rows": rows, "shapes": {k: sorted(list(map(list, v))) for k, v in kinds.items()},
            "same_shape": len({frozenset(v) for v in kinds.values()}) == 1}


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which not in ("all", "run", "write"):
        sys.exit("usage: committee/run.py [all|run|write]")
    os.makedirs(RAW, exist_ok=True)
    if which in ("all", "run"):
        res = the_run()
        with open(os.path.join(RAW, "run.json"), "w") as f:
            json.dump(res, f, indent=2)
        print("wrote target/phase-5/run.json", file=sys.stderr)
    if which in ("all", "write"):
        import write_results
        write_results.write(RAW, OUT, ROOT)


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    main()
