#!/usr/bin/env python3
"""Fail if a file, or a commit message, names a private repository or draft.

The names are held only as salted SHA-256 hashes, so this file does not
publish them. Two kinds:

- word: matched as any whole token, case-insensitively. A token is a run of
  letters, digits, '-' and '_'.
- ref: names that are also ordinary words. They are matched only where they
  read as a reference: in backticks, as a path segment, or before "repo" or
  "repository".

Usage:
  scripts/check-names.py                 check every tracked text file
  scripts/check-names.py FILE...         check these files
  scripts/check-names.py --git-log RANGE also check the messages in RANGE

To add a name, append its hash: the SHA-256 of SALT followed by the name in
lower case, computed locally. Never commit the name itself.
"""

import hashlib
import re
import subprocess
import sys

SALT = "eth-blind-gas/private-name/v1:"

WORD = {
    "b2090bcb33e410bc016b1192ec9e19776b3623f2e558aeab32203a5483aee690",
    "93aabca1484e19210872b1a6226f2206aac24dfe81678ec63716625d77653fff",
    "0204f8c05fbb5ac9deb313391421570e357b2ab9ebf38c5cc634136a62e14212",
    "3d0a7bb330826618a10a36f1bd33e10f623dddd3bca313dd66780409c34ca58b",
    "6ca6e882b7ae888cf28ea5dd2c18b0d73bf70dd0c475d23745c4d3b728f92b97",
    "b5bfe1f8b0f575bffd86e5128d14c00d289b4e0659f2cdea2a472897902abfee",
    "ff0f0e9b1f6315973a2665fcc597c6ca7a7a51d4abd778e50acb7249e6107784",
    "b9f4c2bb0d905886df874cad9985de7a9f4d32578b2ac155cfd45d32dacf9176",
    "e3766e64b2c5148380016bf1044b80d714d3119fc305cf3986e783f73c0e9663",
    "06775fc983e6351a5a9baa1628fc811e7824b3d3852b5abf861b9832a7d042ef",
    "727960cd3b2ff79ad9abff7827530060303678c5b171e9ce7218341d5074ed2f",
    "3221c98344219c6020f6d4ad6d090c8642be7c09f7172d79a815265f40a05f44",
    "d376cfdfb87a99c9777c663e26f58ddb8ef63b9c222d9f52843e2c68a956ac68",
    "be30712ac2aa3a5033aa90fa270a24b0ab3a44e7c8168b69d4172dad12d7d072",
    "e00a6284069f8b44fa60e057404ed4a8b20dce16f1231e587fdd9c3432ac1fda",
    "287c6e4c021b9229a8b8b49e0ee6e749767f286d4dca18043389ca14a4b1c209",
    "4817e7c0c9371775cebce952c9552f30d3b31264bd74699032afc5693d0c5c6a",
    "0bc4209e400fcc72bf001cf67b41a083876b8692f2c797256ca487b59b585bd9",
}

REF = {
    "aded51f659314063ec025ecab9a07e32a225c08710f2658633d21ca4f273e1c2",
    "c0b0911faf49ed646b633578429dde445101a5aa624fa3bccd210fd56e5e9804",
}

TOKEN = re.compile(r"[A-Za-z0-9_-]+")
REF_FORMS = [
    re.compile(r"`([A-Za-z0-9_-]+)`"),
    re.compile(r"(?:^|[\s(/])([A-Za-z0-9_-]+)/"),
    re.compile(r"/([A-Za-z0-9_-]+)(?=$|[\s)/.,`])"),
    re.compile(r"\b([A-Za-z0-9_-]+)\s+repo(?:sitory)?\b", re.IGNORECASE),
]

TEXT_SUFFIXES = (
    ".md", ".txt", ".py", ".sh", ".yml", ".yaml", ".toml", ".json",
    ".sol", ".yul", ".rs", ".ts", ".js", ".tex",
)


def digest(name):
    return hashlib.sha256((SALT + name.lower()).encode()).hexdigest()


def hits(text):
    found = set()
    for tok in TOKEN.findall(text):
        if digest(tok) in WORD:
            found.add(tok)
    for form in REF_FORMS:
        for tok in form.findall(text):
            if digest(tok) in REF:
                found.add(tok)
    return found


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=True
    ).stdout.split("\n")
    return [f for f in out if f.endswith(TEXT_SUFFIXES) or f in ("LICENSE",)]


def main(argv):
    args = list(argv)
    log_range = None
    if "--git-log" in args:
        i = args.index("--git-log")
        log_range = args[i + 1]
        del args[i : i + 2]
    files = args or tracked_files()
    bad = 0
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                if hits(line):
                    print(f"{path}:{lineno}: names a private repository or draft")
                    bad += 1
        # A path itself can carry a name.
        if hits(path):
            print(f"{path}: its path names a private repository or draft")
            bad += 1
    if log_range:
        log = subprocess.run(
            ["git", "log", "--format=%H%n%B", log_range],
            capture_output=True, text=True, check=True,
        ).stdout
        commit = None
        for line in log.split("\n"):
            # SHA-1 or SHA-256 object names: this repository uses SHA-256.
            if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", line):
                commit = line
                continue
            if hits(line):
                print(f"commit {commit[:12]}: its message names a private repository or draft")
                bad += 1
    if bad:
        print(f"check-names: {bad} finding(s)")
        return 1
    print(f"check-names: {len(files)} file(s) clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
