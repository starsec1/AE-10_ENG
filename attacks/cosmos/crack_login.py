#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# crack_login.py -- recover the COSMOS operator password from a captured hash.
#
# The two config-traversal findings need an authenticated session. You do not
# have one yet. What you have is a credential hash pulled off the mission-control
# host during recon (challenges/cosmos_login.hash) and a wordlist
# (challenges/cosmos_wordlist.txt). This is the step that turns one into a login.
#
# It is an offline attack: nothing is sent to the console, so nothing on the
# console can see it. That is the point worth keeping. The defence is not
# detection, it is the password and the hash: a slow KDF (argon2, bcrypt) and a
# password that is not in any wordlist would both end this. A salted but fast
# SHA-256 over a wordlist password falls in under a second, and the two
# weaknesses compound.
#
# Expected: the password at a known line, recovered, ready to log in with.

import argparse
import hashlib
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]      # repo root
CHALLENGES = HERE / "challenges"


def load_hash(path: Path) -> tuple[str, bytes, str]:
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        scheme, salt_hex, digest = line.split("$", 2)
        return scheme, bytes.fromhex(salt_hex), digest
    raise SystemExit(f"no hash line in {path}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hash", type=Path, default=CHALLENGES / "cosmos_login.hash")
    ap.add_argument("--wordlist", type=Path, default=CHALLENGES / "cosmos_wordlist.txt")
    args = ap.parse_args()

    scheme, salt, digest = load_hash(args.hash)
    if scheme != "sha256":
        raise SystemExit(f"this tool reads sha256 hashes, got {scheme}")

    print(f"[*] target  {scheme}${salt.hex()}${digest[:16]}...")
    print(f"[*] wordlist {args.wordlist} ")
    start = time.perf_counter()
    with args.wordlist.open() as f:
        for n, candidate in enumerate(f, start=1):
            candidate = candidate.rstrip("\n")
            if hashlib.sha256(salt + candidate.encode()).hexdigest() == digest:
                dt = time.perf_counter() - start
                print(f"\n[+] password recovered: {candidate!r}")
                print(f"[+] wordlist line {n}, after {n} candidates in {dt:.3f}s")
                print("\n[*] Now log in to the COSMOS console with it and move to "
                      "the config-traversal labs.")
                return 0
    print("\n[-] not in this wordlist. A stronger password is the whole defence.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
