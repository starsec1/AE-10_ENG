# Testing and verification

The lab has four test suites plus the live attack-to-detection path. Everything
below was run and passed on **Ubuntu 24.04.5 LTS / Python 3.12.3** (the student
VM distro) on 2026-12-09.

## The suites

Each piece has its own tests. From a checkout:

```bash
cd bench/sim          && python3 -m pytest -q    # virtual FlatSat protocol
cd bench/ids          && python3 -m pytest -q    # Space IDS rules, sensor, console
cd bench/c3           && python3 -m pytest -q    # PWNSAT C3 framing
cd bench/cosmos-guard && python3 -m pytest -q    # COSMOS exploit detections
```

| Suite | Tests | Covers |
|---|---|---|
| `bench/sim` | 13 | SPP framing, the command handlers, RESETC and BROADCAST receipt events |
| `bench/ids` | 15 | the detection rules, the inline sensor, the console API |
| `bench/c3` | 5 | USB framing in the ground console |
| `bench/cosmos-guard` | 12 | the three COSMOS findings and the brute-force rule, each with an exploit and a benign twin |

Total: **45 tests**, all passing.

## The live path

The nine attack-to-detection exercises were each run against a fresh satellite
from the starting state they need, and the sensor raised the expected alert. The
exact commands are in [ATTACKS.md](ATTACKS.md).

| Exercise | Starting state | Alert raised |
|---|---|---|
| `00_recon_apid_enum` | default | `unknown-apid-rate` |
| `05_replay` | default | `duplicate-frame` |
| `01_fuzzing_crash --sweep` | default | `length-underflow` |
| `02_command_injection` | `--no-secure-link` | `unauthenticated-tc` |
| `03_gps_spoofing` | default | `position-jump` |
| `04_gs_auth_spoofing --inside-window` | `--gs-mode` | `command-before-auth` |
| `06_resetc` | `--no-secure-link` | `unauthenticated-tc` |
| `07_secure_link_downgrade` | default | `secure-link-downgrade` |
| `08_flash_read_dump` | default | `flash-read-sweep` |

`09_gate_exemption_chain` is an advanced extension that does not complete in the
all-virtual sim; see [ATTACKS.md](ATTACKS.md).

## The credential lab and COSMOS

```bash
python3 attacks/cosmos/crack_login.py      # recovers the password at line 15700
cd challenges && python3 make_cosmos_wordlist.py   # regenerate the wordlist + hash
```

## Running it the way a student does

The suites run on the host Python above, but the lab runs in a container. To
verify the container the way a student will use it:

```bash
docker compose up --build
# second terminal:
docker compose exec lab python3 -m pytest -q bench/sim bench/ids bench/cosmos-guard
```

### Platforms checked

- **Ubuntu 24.04.5 LTS, arm64, Docker (Colima):** full stack, 45 suite tests, all
  nine live exercises, the credential crack and the COSMOS suite. Passed.
- **amd64:** the earlier Spanish lab package was checked on amd64 and arm64; this
  English package has not yet been re-run on amd64. Students on x86 laptops should
  be covered by the same Debian container the compose builds, but a one-command
  `docker compose up --build` on an amd64 host is the last gap to close.

### Notes on the environment

- Under 4 GB of RAM the three processes contend; the setup guide asks for more.
- `requestAnimationFrame`-style timing is not a factor here; the tests are
  deterministic.
- The RESETC exercise reboots the satellite (about 2 seconds) and the sensor
  drains its receipt event before the port tears down. If you script it, allow a
  few seconds after the attack before reading the sensor.
