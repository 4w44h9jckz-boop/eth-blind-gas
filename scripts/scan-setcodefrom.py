#!/usr/bin/env python3
"""Scans the frames payer's code for EIP-8298's SETCODEFROM, as a mempool
rule would, and writes results/phase-6/setcodefrom-scan.json.

EIP-8141's mempool refuses a proof frame's verifier whose code contains a
`SETCODEFROM` instruction (`0xA7`), "excluding `PUSH` data and other
immediates", once EIP-8298 is active; EIP-8298 asks the same of contracts
reached through `CALL*` or `EXTCODE*` in the validation prefix. A ticket
payer is the target of a `pay` frame, which neither rule covers today. If a
rule that recognised payers by their template were written the same way, it
would scan the payer's whole code: the template, then 352 bytes of terms
(the key, $\\chi$, $D$ and the end of the window), which a linear scan reads
as instructions too.

The scan here reads code from its first byte, skips the immediates of PUSH1
to PUSH32, and reports every other `0xA7`. It is run on:
- the template of each profile in `vectors/frames-payer.json`;
- the four payers deployed in Phase 4's run, from `vectors/frames-run.json`;
- payers under random keys: each G2 coordinate 16 zero bytes and a field
  element drawn uniformly below the BLS12-381 modulus, as EIP-2537 encodes
  it, $\\chi$ uniform, and $D$ and the window's end those of the first Phase 4
  payer.

  scripts/scan-setcodefrom.py [N] [SEED]   N random keys (100000), seed (1)

Needs `cast`, for keccak256.
"""
import datetime
import json
import platform
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results/phase-6/setcodefrom-scan.json"
SETCODEFROM = 0xA7
TERMS = [("pk", 256), ("chi", 32), ("D", 32), ("until", 32)]
P = int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16)


def sh(cmd):
    return subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def keccak(b):
    return sh(["cast", "keccak", "0x" + b.hex()])


def scan(code):
    """Offsets at which a linear scan reads 0xA7 as an instruction."""
    hits, i = [], 0
    while i < len(code):
        op = code[i]
        if op == SETCODEFROM:
            hits.append(i)
        if 0x60 <= op <= 0x7F:
            i += op - 0x5F
        i += 1
    return hits


def where(offset, template_length):
    """Names the part of the code an offset falls in."""
    if offset < template_length:
        return "template"
    at = offset - template_length
    for name, size in TERMS:
        if at < size:
            return name
        at -= size
    return "past the terms"


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1

    templates = {}
    payers = json.loads((ROOT / "vectors/frames-payer.json").read_text())
    for name, p in payers["profiles"].items():
        init = bytes.fromhex(p["initcode"][2:])
        t = init[-p["template_length"]:]
        if keccak(t) != p["template_keccak"]:
            sys.exit(f"{name}: the template is not the initcode's tail")
        templates[name] = {"length": len(t), "keccak": p["template_keccak"], "hits": scan(t)}

    run = json.loads((ROOT / "vectors/frames-run.json").read_text())
    length = run["payer_template"]["length"]
    deployed = []
    for part in ("client", "admission"):
        for k in run[part]["keys"]:
            code = bytes.fromhex(k["payer_code"][2:])
            hits = scan(code)
            deployed.append({"part": part, "payer": k["payer"], "code_length": len(code),
                             "hits": [{"offset": h, "in": where(h, length)} for h in hits]})

    first = bytes.fromhex(run["client"]["keys"][0]["payer_code"][2:])
    template, tail = first[:length], first[-64:]
    rng = random.Random(seed)
    flagged, by_part = 0, {}
    for _ in range(n):
        pk = b"".join(bytes(16) + rng.randrange(P).to_bytes(48, "big") for _ in range(4))
        chi = rng.getrandbits(256).to_bytes(32, "big")
        hits = scan(template + pk + chi + tail)
        if hits:
            flagged += 1
            for part in {where(h, length) for h in hits}:
                by_part[part] = by_part.get(part, 0) + 1

    status = sh(["git", "status", "--porcelain", "--", ".", ":!results"])
    result = {
        "phase": 6,
        "date": datetime.date.today().isoformat(),
        "commit": sh(["git", "rev-parse", "HEAD"]),
        "uncommitted_changes": status != "",
        "command": f"python3 scripts/scan-setcodefrom.py {n} {seed}",
        "input": "vectors/frames-payer.json (the templates), vectors/frames-run.json (Phase 4's four deployed "
                 f"payers), and {n} random keys from Python's random.Random({seed})",
        "toolchain": {"python": platform.python_version(), "cast": sh(["cast", "--version"]).splitlines()[0]},
        "output": {
            "claim": "a scan of the whole payer code for SETCODEFROM, excluding PUSH immediates, as EIP-8141 "
                     "scans a proof frame's verifier, flags a share of ticket payers through their terms alone",
            "how": "a linear scan from the first byte that skips the immediates of PUSH1 to PUSH32 and reports "
                   "every other 0xA7",
            "templates": templates,
            "deployed_payers": deployed,
            "random_keys": {"n": n, "seed": seed, "flagged": flagged, "share_flagged": flagged / n,
                            "flagged_by_part": dict(sorted(by_part.items()))},
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result["output"]["random_keys"]))


if __name__ == "__main__":
    main()
