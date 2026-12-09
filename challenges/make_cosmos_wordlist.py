#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the credential-attack challenge for the COSMOS ground station.

Writes two files, reproducibly (fixed seed), so every student gets the same
hunt:

    cosmos_wordlist.txt   20,000 realistic passwords, one per line
    cosmos_login.hash     the operator credential captured from mission control

The real password sits at line 15700. It is weak enough to be in a wordlist and
far enough down that a dictionary attack is the only way to it: no guessing the
top ten. The hash is salted SHA-256, which is the finding as much as the
password is. A real console should use a slow KDF (argon2, bcrypt); with a fast
hash, twenty thousand candidates fall in under a second, and that speed is the
lesson.

    python3 make_cosmos_wordlist.py        # regenerate both files
"""
from __future__ import annotations

import hashlib
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
WORDLIST = os.path.join(HERE, "cosmos_wordlist.txt")
HASHFILE = os.path.join(HERE, "cosmos_login.hash")

TOTAL = 20000
TARGET_LINE = 15700                     # 1-indexed line of the real password
PASSWORD = "Operator!2026"
SALT = "7a1c9f42e0b85d36"               # captured alongside the hash
SEED = 20261212                          # the class date, so it is reproducible

# Bases a tired operator actually picks from: common words, names, keyboard
# runs, and a few that drift in from the mission itself.
BASES = [
    "password", "admin", "welcome", "login", "root", "user", "guest", "test",
    "summer", "winter", "spring", "autumn", "dragon", "falcon", "eagle",
    "shadow", "master", "monkey", "sunshine", "princess", "flower", "superman",
    "batman", "football", "baseball", "soccer", "hockey", "qwerty", "azerty",
    "letmein", "trustno1", "iloveyou", "whatever", "freedom", "ninja", "access",
    "michael", "jennifer", "jessica", "ashley", "daniel", "andrew", "joshua",
    "matthew", "nicole", "hannah", "thomas", "charlie", "george", "william",
    "cosmos", "orbit", "ground", "station", "mission", "control", "operator",
    "payload", "downlink", "uplink", "telemetry", "command", "satellite",
    "apogee", "perigee", "beacon", "antenna", "gateway", "console", "houston",
    "launch", "nominal", "contingency", "science", "thruster", "navigation",
    "secret", "private", "backup", "service", "manager", "support", "system",
    "network", "server", "database", "default", "changeme", "temp", "demo",
    "spacex", "starlink", "voyager", "cassini", "hubble", "kepler", "artemis",
    "jordan", "harley", "ranger", "hunter", "buster", "soccer", "tigger",
    "charlie", "robert", "jackson", "taylor", "hannah", "amanda", "samantha",
    "computer", "internet", "chocolate", "cookie", "pepper", "ginger", "banana",
    "orange", "purple", "silver", "golden", "diamond", "phoenix", "thunder",
    "storm", "winter2", "mustang", "corvette", "ferrari", "yamaha", "honda",
    "liverpool", "chelsea", "arsenal", "barcelona", "madrid", "boston", "denver",
    "austin", "dakota", "phoenix2", "cheyenne", "maverick", "goose", "viper",
    "raptor", "harrier", "tomcat", "spitfire", "lightning", "comet", "meteor",
    "nebula", "quasar", "pulsar", "galaxy", "andromeda", "polaris", "sirius",
    "vega", "rigel", "antares", "atlas", "titan", "saturn", "jupiter", "neptune",
    "mercury", "gemini", "apollo", "soyuz", "mir", "skylab", "columbia",
    "challenger", "discovery", "atlantis", "endeavour", "enterprise", "pioneer",
]
# Suffixes and prefixes, the padding people add to clear a policy.
TAILS = ["", "1", "12", "123", "1234", "12345", "!", "!!", "@", "#", "$",
         "01", "02", "007", "99", "69", "88", "00", "11", "22", "77", "21",
         "2017", "2018", "2019", "2020", "2021", "2022", "2023", "2024", "2025",
         "2026", "!1", "1!", "123!", "@123", "#1", "$1", "1234!", "!23", "99!",
         "2020!", "2021!", "2022!", "2023!", "2024!", "01!", "007!", "100", "321"]
LEET = str.maketrans({"a": "@", "o": "0", "e": "3", "i": "1", "s": "$"})


def variants(base: str):
    forms = {base, base.capitalize(), base.upper(), base.translate(LEET),
             base.capitalize().translate(LEET)}
    for form in forms:
        for tail in TAILS:
            yield form + tail


def build_pool() -> list[str]:
    pool: set[str] = set()
    for base in BASES:
        for w in variants(base):
            pool.add(w)
    pool.discard(PASSWORD)              # the target is placed, never drawn
    words = sorted(pool)               # stable before the seeded shuffle
    random.Random(SEED).shuffle(words)
    return words


def main() -> int:
    words = build_pool()
    if len(words) < TOTAL - 1:
        raise SystemExit(f"pool too small: {len(words)} < {TOTAL - 1}")
    chosen = words[: TOTAL - 1]
    chosen.insert(TARGET_LINE - 1, PASSWORD)
    assert len(chosen) == TOTAL
    assert chosen[TARGET_LINE - 1] == PASSWORD
    assert chosen.count(PASSWORD) == 1

    with open(WORDLIST, "w") as f:
        f.write("\n".join(chosen) + "\n")

    digest = hashlib.sha256(bytes.fromhex(SALT) + PASSWORD.encode()).hexdigest()
    with open(HASHFILE, "w") as f:
        f.write(f"# operator credential captured from the COSMOS host\n")
        f.write(f"# scheme: sha256(salt || password), salt is hex\n")
        f.write(f"sha256${SALT}${digest}\n")

    print(f"wrote {WORDLIST} ({TOTAL} lines, target at line {TARGET_LINE})")
    print(f"wrote {HASHFILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
