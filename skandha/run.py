#!/usr/bin/env python3
"""Runs Phase 3 through skandha and writes results/phase-3/.

Each run starts a fresh anvil (Prague), runs contracts/script/Phase3.s.sol's
Setup, starts a fresh skandha in safe mode (ERC-7562's rules, JavaScript
tracer, manual bundling) between a counting JSON-RPC proxy and the chain,
sends operations with ts/e2e-4337, and stops both. The runs:

1. skandha as it is, default configuration: the first spend;
2. skandha as it is, with the configuration's precompiles set to 0x0a-0x11:
   the first spend;
3. skandha patched, profile off: the first spend, then the attacks;
4. skandha patched, profile on: the first spend, then the attacks.

Needs skandha/setup.sh run first (target/skandha/base and patched), and
npm ci in ts/e2e-4337. Local chains only: Setup refuses any chain id but
31337. Run from anywhere: python3 skandha/run.py
"""
import datetime
import hashlib
import http.server
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CONTRACTS = os.path.join(ROOT, "contracts")
E2E = os.path.join(ROOT, "ts", "e2e-4337")
TREES = os.path.join(ROOT, "target", "skandha")
RAW = os.path.join(ROOT, "target", "phase-3")
OUT = os.path.join(ROOT, "results", "phase-3")
CHAIN_PORT, PROXY_PORT, API_PORT = 8548, 8547, 14337
CHAIN = f"http://127.0.0.1:{CHAIN_PORT}"
PROXY = f"http://127.0.0.1:{PROXY_PORT}"
BUNDLER = f"http://127.0.0.1:{API_PORT}/rpc"
# anvil's second development account, skandha's relayer; a local key.
RELAYER = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
SKANDHA_COMMIT = "0ebb0c1c0609fc487b50ebe7d8dcdb1bb8d0ef33"


def run(cmd, cwd=ROOT, env=None):
    print("+", " ".join(cmd), file=sys.stderr)
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, env=env)
    if r.returncode != 0:
        sys.stderr.write(r.stdout[-4000:] + r.stderr[-4000:])
        sys.exit(f"failed: {' '.join(cmd)}")
    return r.stdout.strip()


def first_line(cmd, cwd=ROOT):
    return run(cmd, cwd).splitlines()[0]


class Counts:
    """JSON-RPC methods the bundler sent to the chain, counted."""

    def __init__(self):
        self.lock = threading.Lock()
        self.by_method = {}

    def add(self, body):
        calls = body if isinstance(body, list) else [body]
        with self.lock:
            for c in calls:
                m = c.get("method", "?")
                self.by_method[m] = self.by_method.get(m, 0) + 1

    def snapshot(self):
        with self.lock:
            return dict(self.by_method)


def proxy(counts):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps(counts.snapshot()).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            data = self.rfile.read(int(self.headers.get("content-length", 0)))
            try:
                counts.add(json.loads(data))
            except ValueError:
                pass
            req = urllib.request.Request(CHAIN, data=data, headers={"content-type": "application/json"})
            with urllib.request.urlopen(req, timeout=120) as r:
                out = r.read()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def wait_for(url, body):
    for _ in range(300):
        try:
            req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                         headers={"content-type": "application/json"})
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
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


def one_run(name, tree, extra_config, scripts):
    """A fresh chain, Setup, a fresh skandha; runs each (script, out) in turn."""
    # The previous run's processes may take a few seconds to let go.
    for port in (CHAIN_PORT, PROXY_PORT, API_PORT):
        for _ in range(150):
            if port_free(port):
                break
            time.sleep(0.2)
        else:
            sys.exit(f"port {port} is in use: stop what holds it first")
    d = os.path.join(RAW, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    anvil = subprocess.Popen(["anvil", "--hardfork", "prague", "--port", str(CHAIN_PORT), "--silent"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    counts = Counts()
    server = proxy(counts)
    bundler = None
    try:
        wait_for(CHAIN, {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
        run(["forge", "script", "--rpc-url", CHAIN, "--broadcast", "--slow",
             "--gas-estimate-multiplier", "300", "script/Phase3.s.sol:Setup"], cwd=CONTRACTS)
        shutil.copy(os.path.join(RAW, "setup.json"), os.path.join(d, "setup.json"))
        with open(os.path.join(d, "setup.json")) as f:
            setup = json.load(f)
        config = {
            "entryPoints": [setup["entry_point"]],
            "relayers": [RELAYER],
            "rpcEndpoint": PROXY,
            "eip7702": True,
            "nativeTracer": False,
            "minStake": "10000000000000000",
            "minUnstakeDelay": 86400,
            "bundleInterval": 100000,
            "useropsTTL": 3600,
        }
        config.update({k: (setup["issuer"] if v == "$issuer" else v) for k, v in extra_config.items()})
        with open(os.path.join(d, "skandha-config.json"), "w") as f:
            json.dump(config, f, indent=2)
        log = open(os.path.join(d, "skandha.log"), "w")
        bundler = subprocess.Popen(
            ["./skandha", "standalone", "--configFile", os.path.join(d, "skandha-config.json"),
             "--dataDir", os.path.join(d, "db"), "--executor.bundlingMode", "manual",
             "--api.port", str(API_PORT)],
            cwd=os.path.join(TREES, tree), stdout=log, stderr=subprocess.STDOUT,
            env={**os.environ, "NODE_BACKEND": "js"}, start_new_session=True)
        wait_for(BUNDLER, {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
        outs = {}
        for script, out in scripts:
            path = os.path.join(d, out)
            args = [os.path.join(d, "setup.json"), CHAIN, BUNDLER]
            if script == "src/attacks.ts":
                args.append(PROXY)
            run(["node", script, *args, path], cwd=E2E)
            with open(path) as f:
                outs[out] = json.load(f)
        return setup, config, outs, counts.snapshot()
    finally:
        if bundler:
            stop(bundler)
        server.shutdown()
        server.server_close()
        stop(anvil)


def abi_words(data):
    return [data[i:i + 32] for i in range(0, len(data), 32)]


def decode_failed_op(hexdata):
    """EntryPoint v0.9.0's FailedOp(uint256,string) or FailedOpWithRevert(uint256,string,bytes)."""
    b = bytes.fromhex(hexdata[2:])
    sel, body = b[:4].hex(), b[4:]
    names = {"220266b6": "FailedOp", "65c8fd4d": "FailedOpWithRevert"}
    if sel not in names:
        return {"selector": "0x" + sel}

    def dyn(offset):
        n = int.from_bytes(body[offset:offset + 32], "big")
        return body[offset + 32:offset + 32 + n]

    out = {"error": names[sel], "op_index": int.from_bytes(body[0:32], "big"),
           "reason": dyn(int.from_bytes(body[32:64], "big")).decode()}
    if sel == "65c8fd4d":
        inner = dyn(int.from_bytes(body[64:96], "big"))
        out["inner"] = "0x" + inner.hex()
        out["inner_error"] = payer_errors().get(inner[:4].hex())
    return out


_PAYER_ERRORS = {}


def payer_errors():
    """contracts/src/TicketPaymaster.sol's errors, by selector."""
    if not _PAYER_ERRORS:
        src = open(os.path.join(CONTRACTS, "src", "TicketPaymaster.sol")).read()
        for name, args in re.findall(r"error (\w+)\(([^)]*)\);", src):
            sig = name + "(" + ",".join(a.split()[0] for a in args.split(",") if a.strip()) + ")"
            _PAYER_ERRORS[run(["cast", "sig", sig])[2:]] = sig
    return _PAYER_ERRORS


def second_validation_failures(log_path):
    """The operations skandha deleted when it validated them again while building a bundle, and why."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", open(log_path).read())
    return [{"operation": h, "reason": why} for h, why in
            re.findall(r"(0x[0-9a-f]{64}) failed 2nd validation: (.*?)\. Deleting\.\.\.", text)]


def bundle_failures(log_path):
    """The bundles skandha cancelled because estimating them failed: the operations, in order, and why."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", open(log_path).read())
    out = []
    for m in re.finditer(r"DEBUG \(\d+\): ((?:0x[0-9a-f]{64}(?:; )?)+) failed on chain estimation\. deleting\.\.\.", text):
        data = re.search(r'"data": "(0x[0-9a-f]+)"', text[m.end():])
        out.append({"operations": m.group(1).split("; "),
                    "revert": decode_failed_op(data.group(1)) if data else None})
    return out


def sha256_file(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    for tree in ("base", "patched"):
        if not os.path.exists(os.path.join(TREES, tree, "packages", "executor", "lib")):
            sys.exit(f"run skandha/setup.sh first: {tree} is not built")
    os.makedirs(OUT, exist_ok=True)
    commit = run(["git", "rev-parse", "HEAD"])
    dirty = run(["git", "status", "--porcelain", "--", ".", ":!results"]) != ""
    date = datetime.date.today().isoformat()
    patches = sorted(os.listdir(os.path.join(HERE, "patches")))
    toolchain = {
        "forge": first_line(["forge", "--version"]),
        "anvil": first_line(["anvil", "--version"]),
        "node": run(["node", "--version"]),
        "bun": run(["bun", "--version"]),
        "skandha": f"https://github.com/4w44h9jckz-boop/skandha at {SKANDHA_COMMIT}",
        "patches": {p: "sha256:" + sha256_file(os.path.join(HERE, "patches", p)) for p in patches},
    }

    def head(command, inp):
        return {"phase": 3, "date": date, "commit": commit, "uncommitted_changes": dirty,
                "command": command, "input": inp, "toolchain": toolchain}

    first = ("src/first-spend.ts", "first-spend.json")
    attacks = ("src/attacks.ts", "attacks.json")
    precompiles = ["0x" + format(i, "040x") for i in range(0x0A, 0x12)]
    runs = {
        "base-default": ("base", {}, [first]),
        "base-precompiles": ("base", {"precompiles": precompiles}, [first]),
        "patched-no-profile": ("patched", {}, [first, attacks]),
        "patched-profile": ("patched", {"ticketIssuer": "$issuer"}, [first, attacks]),
    }
    got = {name: one_run(name, *spec) for name, spec in runs.items()}

    setup = got["patched-profile"][0]
    inp = (f"contracts/script/Phase3.s.sol:Setup on a fresh anvil per run: EntryPoint v0.9.0 at {setup['entry_point']}, "
           f"the issuer, the payer staked with 1 ether and an unstake delay of one day, Simple7702Account, eight "
           f"stealth accounts holding 100 DEMO each and no ether, twelve key-mode tickets and one slot-mode "
           f"ticket answered; skandha standalone in safe mode with nativeTracer false, minStake 0.01 ether, "
           f"minUnstakeDelay 86400, eip7702 true, manual bundling")
    cmd = "python3 skandha/run.py (after skandha/setup.sh)"

    def first_spend_view(o):
        if "refused" in o:
            return {"included": False, "refused": o["refused"]}
        return {
            "included": o["first"]["success"],
            "stealth_ether_before_wei": o["before"]["ether_wei"],
            "stealth_ether_after_first_wei": o["after_first"]["ether_wei"],
            "stealth_ether_after_second_wei": o["after_second"]["ether_wei"],
            "credit_after_first_wei": o["after_first"]["deposit_wei"],
            "token_before": o["before"]["token"],
            "token_after_second": o["after_second"]["token"],
            "code_after_first": o["after_first"]["code"],
            "bundle_tx_type": o["first"]["bundle_tx_type"],
            "bundle_authorization_list_length": o["first"]["bundle_authorization_list_length"],
            "user_op_hash_matches_entry_point": o["first"]["hash_matches"],
            "first_bundle_gas_used": o["first"]["bundle_gas_used"],
            "second_paid_from_credit": o["second"]["success"] and o["second"].get("paymaster")
            in (None, "0x", "0x0000000000000000000000000000000000000000"),
            "second_bundle_gas_used": o["second"]["bundle_gas_used"],
        }

    write("first-spend.json", {
        **head(cmd, inp),
        "runs": {name: {"skandha": spec[0], "config_beyond_the_common": spec[1],
                        "first_spend": first_spend_view(got[name][2]["first-spend.json"])}
                 for name, spec in runs.items()},
        "raw": {name: got[name][2]["first-spend.json"] for name in runs},
    })

    def attack_view(name):
        o = got[name][2]["attacks.json"]
        names = {s["user_op_hash"]: s["name"] for r in (o["first_round"], o["flood"])
                 for s in r["sent"] if s.get("user_op_hash")}

        def rnd(r):
            return {
                "operations": [{k: s.get(k) for k in ("name", "what", "accepted", "error", "simulations", "included")}
                               for s in r["sent"]],
                "accepted": sum(1 for s in r["sent"] if s["accepted"]),
                "included": sum(1 for s in r["sent"] if s.get("included")),
                "simulations": sum(s["simulations"] for s in r["sent"]),
                "mempool_before_bundling": r["mempool_before_bundling"],
                "mempool_after_bundling": r["mempool_after_bundling"],
                "paymaster_reputation_after": r["paymaster_reputation"],
            }

        failures = bundle_failures(os.path.join(RAW, name, "skandha.log"))
        for f in failures:
            f["operations"] = [names.get(h, h) for h in f["operations"]]
        dropped = second_validation_failures(os.path.join(RAW, name, "skandha.log"))
        for f in dropped:
            f["operation"] = names.get(f["operation"], f["operation"])
        return {
            "first_round": rnd(o["first_round"]),
            "flood": {"accounts": o["flood"]["accounts"], "ticket": o["flood"]["ticket"], **rnd(o["flood"])},
            "bundles_cancelled_by_skandha": failures,
            "deleted_at_second_validation": dropped,
            "bundle_errors": o["bundle_errors"],
        }

    write("attacks.json", {
        **head(cmd, inp + "; then ts/e2e-4337/src/attacks.ts, after the first spend, against the same bundler"),
        "simulations_are": "debug_traceCall requests skandha sent to the chain while answering the operation, "
                           "counted by run.py's proxy",
        "bundles_cancelled_are": "skandha's log lines '<hashes> failed on chain estimation. deleting...', the "
                                 "operations named in bundle order, with the revert eth_estimateGas returned",
        "without_profile": attack_view("patched-no-profile"),
        "with_profile": attack_view("patched-profile"),
    })


def write(name, body):
    path = os.path.join(OUT, name)
    with open(path, "w") as f:
        json.dump(body, f, indent=2)
        f.write("\n")
    print("wrote", os.path.relpath(path, ROOT), file=sys.stderr)


if __name__ == "__main__":
    main()
