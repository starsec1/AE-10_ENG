# Ground-station track: COSMOS

The satellite is not the only thing an attacker reaches. The console that drives
it is software too, and its flaws never cross the radio link, so the Space IDS
cannot see them. This track is the second detection surface: what the ground
software loads, and what it is handed.

It covers three published findings in OpenC3 COSMOS (versions before 7.4.0) and
the credential step that reaches two of them.

| Finding | Surface | Detector rule | Class |
|---|---|---|---|
| CVE-2026-147525 | config / host | `config-read-traversal` | CWE-22 path traversal |
| CVE-2026-147526 | config / host | `secret-file-traversal` | CWE-22 path traversal |
| CVE-2026-147510 | telemetry / wire | `oversized-declared-length` | CWE-789 unbounded allocation |

The detector lives in `bench/cosmos-guard`. Its own README has the API; this file
is the exercise.

## Where the target comes from

The COSMOS instance you attack is **your own**, run on your machine, the same way
the satellite lab is yours. The console authenticates with a single password
(OpenC3 Core; the user model is an Enterprise feature). The class provides the
target definition and the vulnerable version to run; this repository ships the
attacker tooling, the detector, and the challenge files, not a COSMOS install.

## Step 1: get in (the credential lab)

The two path-traversal findings need an authenticated session to load a crafted
config or plugin. You do not have one. What you have is a credential hash pulled
off the mission-control host during recon and a wordlist. This step turns one into
a login.

Files, in `challenges/`:

- `cosmos_wordlist.txt` — 20,000 realistic passwords, one per line.
- `cosmos_login.hash` — the captured operator credential (salted SHA-256).
- `make_cosmos_wordlist.py` — regenerates both, reproducibly.

Run the offline crack:

```bash
python3 attacks/cosmos/crack_login.py
```

It recovers the password at wordlist line 15700 in well under a second, and prints
it. Log in to your COSMOS console with it and move to step 2.

**Why it is this fast, and what that teaches:** the hash is salted but a fast
SHA-256, so twenty thousand candidates fall instantly. A slow KDF (argon2, bcrypt)
and a password outside any wordlist would each end this attack on their own. The
weak hash and the weak password compound.

**This step is silent by design.** An offline crack sends nothing to the console,
so nothing on the console can see it. The defense is not detection, it is the
password and the hash. The *online* variant (walking the wordlist against the live
login) is loud, and `cosmos-guard` catches it as `credential-brute-force` on the
run of failed logins. The quiet path is the one you cannot detect; that is the
finding, not a gap.

## Step 2: escape the plugin directory (147525, 147526)

Once authenticated, a crafted config or plugin names a file by a path that leaves
the plugin tree. `ConfigParser#read_file` and the `SECRET FILE` directive both
open it without checking containment.

`cosmos-guard` models the exact decision the vulnerable versions make without a
guard, and adds the check they are missing. Prove it with the exploit suite:

```bash
cd bench/cosmos-guard
python3 -m pytest -q
```

Each finding has an exploit that fires and a benign twin that stays silent:

- `config-read-traversal`: an `INCLUDE "../../../../etc/passwd"` fires; a benign
  `INCLUDE` or `LOAD` inside the tree does not.
- `secret-file-traversal`: `SECRET FILE auth_key "../../etc/shadow"` fires; a
  secret pointing inside the plugin does not.

**Defense:** resolve every config-named path and require it to stay inside the
plugin root before opening it (`is_within` in `cosmos_guard/model.py`).

## Step 3: the telemetry DoS (147510), last

This one needs no login: it rides the telemetry interface. A LENGTH field declares
a packet far larger than any real one, and a reader that trusts it tries to
allocate gigabytes.

```bash
# included in the same suite:
python3 -m pytest -q
```

The `oversized-declared-length` rule flags the impossible length **before** any
allocation. The suite proves this with `tracemalloc`: catching a declared 4.29 GB
packet costs kilobytes, so the check does not itself become the denial of service.

It is last because it is a denial of service: run it and the interface it targets
stops answering, which ends the session you were working in.

## Remoteness, stated plainly

- **CVE-2026-147510 is remote** (the telemetry interface).
- **CVE-2026-147525 and CVE-2026-147526 are reached through loading a crafted
  config or plugin**, which is the authenticated console surface, not an
  unauthenticated packet. Do not describe all three as remote.

## Confirm before quoting numbers

`model.py` is a faithful model of the vulnerable code paths, not a copy of OpenC3.
Before any course text quotes specifics, confirm against the advisories: the exact
directives that funnel into `ConfigParser#read_file` (the detector is
keyword-agnostic; `READ_FILE_KEYWORDS` is the seed), the LENGTH field layout for
the mission's interface, and each CVSS base score.
