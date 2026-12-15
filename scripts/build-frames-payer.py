#!/usr/bin/env python3
"""Builds the frames ticket payer for each profile and writes, or checks,
vectors/frames-payer.json.

The payer is contracts/src/frames/TicketPayerFrames.yul. A profile changes one
line of it, the address of EIP-8141's SECP256K1_VERIFIER (the line marked
`// @verifier`): the draft's provisional 0x81a1, or 0x12 for ethrex at
a696cc0d. It is compiled by solc 0.8.28 with `--strict-assembly --bin` and no
optimizer, so that every GAS is followed at once by its STATICCALL, as
EIP-8141's validation rules require.

  scripts/build-frames-payer.py          write the file
  scripts/build-frames-payer.py --check  fail if the file differs

solc is $SOLC, or the one svm installs for Foundry.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "contracts/src/frames/TicketPayerFrames.yul"
OUT = ROOT / "vectors/frames-payer.json"
PROFILES = {
    "eip-8141-2026-12-11": "0x81a1",
    "ethrex-a696cc0d": "0x12",
}
SUFFIX = 256 + 32 + 32 + 32  # PK, chi, D, until

# Keccak-256, for the template's hash.
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def solc() -> str:
    if os.environ.get("SOLC"):
        return os.environ["SOLC"]
    for p in [Path.home() / ".svm/0.8.28/solc-0.8.28", Path.home() / ".local/share/svm/0.8.28/solc-0.8.28"]:
        if p.exists():
            return str(p)
    sys.exit("solc 0.8.28 not found: set SOLC, or run forge build once")


# EIP-8141's banned opcodes that the payer never needs, in any path:
# GASPRICE, BLOCKHASH to GASLIMIT, SELFBALANCE, BASEFEE, BLOBBASEFEE, SLOTNUM,
# BALANCE, CREATE, CREATE2, SELFDESTRUCT. SLOAD and SSTORE appear only in
# `redeemed()` and the post-op, which are not validation.
BANNED = {0x3A, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x47, 0x48, 0x4A, 0x4B, 0x31, 0xF0, 0xF5, 0xFF}


def check_opcodes(code: bytes) -> None:
    """Every GAS is followed at once by STATICCALL, and no banned opcode."""
    i = 0
    while i < len(code):
        op = code[i]
        if op == 0x5A and (i + 1 >= len(code) or code[i + 1] != 0xFA):
            sys.exit(f"GAS at {i} is not followed by STATICCALL")
        if op in BANNED:
            sys.exit(f"banned opcode {op:#x} at {i}")
        if op == 0xFE:  # INVALID: the start of the data section (-g2)
            break
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)


def build(verifier: str, compiler: str) -> dict:
    text = SOURCE.read_text()
    marked = [line for line in text.splitlines() if line.rstrip().endswith("// @verifier")]
    if len(marked) != 1:
        sys.exit("expected one line marked // @verifier")
    line = marked[0]
    text = text.replace(line, re.sub(r"v := 0x[0-9a-fA-F]+", f"v := {verifier}", line))
    out = subprocess.run(
        [compiler, "--strict-assembly", "--bin", "-"], input=text, capture_output=True, text=True, check=True
    ).stdout
    initcode = bytes.fromhex(out.strip().split("Binary representation:")[1].split()[0])
    # The constructor copies the runtime with PUSH2 size DUP1 PUSH2 offset PUSH0 CODECOPY.
    m = re.search(rb"\x61(..)\x80\x61(..)\x5f\x39", initcode, re.S)
    size, offset = int.from_bytes(m.group(1), "big"), int.from_bytes(m.group(2), "big")
    runtime = initcode[offset: offset + size]
    check_opcodes(runtime)
    return {
        "secp256k1_verifier": verifier,
        "initcode": "0x" + initcode.hex(),
        "template_length": len(runtime),
        "template_keccak": "0x" + keccak256(runtime).hex(),
        "code_length": len(runtime) + SUFFIX,
    }


def main() -> None:
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    compiler = solc()
    version = subprocess.run([compiler, "--version"], capture_output=True, text=True, check=True).stdout
    if "0.8.28" not in version:
        sys.exit(f"{compiler} is not solc 0.8.28")
    doc = {
        "source": "contracts/src/frames/TicketPayerFrames.yul",
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "solc": "0.8.28 --strict-assembly --bin, no optimizer",
        "layout": "code = template || PK (256) || chi (32) || D (32) || until (32)",
        "profiles": {name: build(v, compiler) for name, v in PROFILES.items()},
    }
    text = json.dumps(doc, indent=2) + "\n"
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit(f"{OUT.relative_to(ROOT)} is not what the payer builds to: run scripts/build-frames-payer.py")
        print("frames payer matches")
    else:
        OUT.write_text(text)
        print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
