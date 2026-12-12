# AE-10 · Lab

The lab for the **Aerospace Cybersecurity Foundations** bootcamp by
[Starsec](https://starsec.io): a satellite, its ground console and a sensor in
the middle, running in containers on your own machine.

```
Virtual FlatSat  ──►  Space IDS  ──►  PWNSAT C3
  the satellite       the sensor      the ground console
```

**None of this transmits over the air.** There is no radio in the lab, you need
no equipment, and the link between the satellite and the console is a
pseudo-terminal inside the container. Nothing leaves your machine.

---

## Documentation

This README is the quick start. The detailed documentation is in [`docs/`](docs/):

| Document | What it covers |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | The three pieces, the wire (CCSDS SPP), the secure link, how the sensor decides |
| [docs/ATTACKS.md](docs/ATTACKS.md) | Every exercise: the vulnerability, the exact command, the alert it raises, the defense |
| [docs/GROUND-STATION.md](docs/GROUND-STATION.md) | The COSMOS track: the credential lab and three published CVEs |
| [docs/TESTING.md](docs/TESTING.md) | The test suites and what was verified, on which platforms |

---

## Before you start

This picks up where the **environment setup guide** you got by email ends: the
virtual machine with Ubuntu and Docker running. If you have not done that yet,
do it first. It covers what hardware you need, how to create the virtual
machine, how to install Docker and how to check it came out right.

Everything below runs **inside that virtual machine**.

---

## 1. Get the lab

```bash
sudo apt-get install -y git
git clone https://github.com/starsec1/AE-10_ENG.git
cd AE-10_ENG
```

---

## 2. Bring it up

```bash
docker compose up --build
```

The first time takes a few minutes: it builds the image and pulls the Python
dependencies. After that it starts in seconds.

When it is up you will see this in the terminal:

```
[lab] starting the virtual FlatSat
[lab] virtual FlatSat up, port /tmp/flatsat/tty
[lab] starting the Space IDS
[lab] Space IDS up, console on 5011 and frames on 5010
[lab] starting PWNSAT C3

  The lab is up.
```

**Leave it running in that terminal** and open another one to work in. If you
would rather it ran in the background, use `docker compose up -d --build`.

---

## 3. Check that it works

Open the two consoles in the virtual machine's browser:

| | |
|---|---|
| **Ground console** | <http://127.0.0.1:8000> |
| **Sensor console** | <http://127.0.0.1:5011> |

The ground console asks for a user. The demo credentials are
`operator` / `pwnsat`, and you change them with the `PWNSAT_C3_USERNAME` and
`PWNSAT_C3_PASSWORD` variables.

**What you need to see before calling it good:** the ground console shows the
satellite's telemetry moving, and the sensor console is quiet. That silence on
clean traffic is the baseline for the course.

---

## 4. Using it during the class

The exercises run from inside the container:

```bash
docker compose exec lab bash
cd /lab/attacks
```

The challenge files that some exercises need are in `/lab/challenges`, and they
can be regenerated from the running satellite:

```bash
python3 /lab/challenges/generate.py
python3 /lab/challenges/verify.py
```

**The class says which one you run and when**, and the lab notebook has the
step by step for each. This repository is the lab, not the course material.

The logs of the three pieces stay in `/lab/logs/` inside the container:

```bash
docker compose exec lab tail -f /lab/logs/ids.log
```

---

## 5. Stopping, restarting and cleaning up

```bash
docker compose down                       # stop
docker compose up -d                      # bring it back
docker compose restart lab                # reset the lab to freshly powered on
docker compose down --rmi local --volumes # delete everything, image included
```

The satellite always starts in the same state, so **restarting the container is
how you get a clean lab** between one exercise and the next.

Some exercises ask for the satellite to start a different way. You do that with
`SIM_ARGS` when you bring it up:

```bash
SIM_ARGS="--gs-mode" docker compose up -d --force-recreate
```

---

## 6. If something does not work

| What you see | What is happening |
|---|---|
| The browser opens neither 8000 nor 5011 | The container is not up. `docker compose ps` will say so |
| The container starts and dies on its own | Find which of the three pieces failed: `docker compose logs` and then `docker compose exec lab cat /lab/logs/flatsat.log` |
| The ground console loads but there is no telemetry | The sensor died and the console was left without data. That is what an inline sensor is supposed to do: `docker compose restart lab` |
| The build fails pulling Python packages | No network, or a proxy in the way. Run `docker compose build` again |
| The lab is very slow or freezes | The virtual machine is short on memory. Under 4 GB the three pieces fight each other |

If the problem is Docker or the virtual machine rather than the lab, it is in
the environment setup guide.

If none of that fixes it, open an issue with the output of:

```bash
docker compose ps
docker compose logs --tail 50
```

---

## 7. What is inside

| Folder | What it is |
|---|---|
| `bench/sim/` | **Virtual FlatSat.** The satellite: its flight software, its telemetry and the commands it accepts |
| `bench/ids/` | **Space IDS.** The sensor that sits in the middle, classifies every frame in both directions and forwards it untouched. It watches; it does not block |
| `bench/c3/` | **PWNSAT C3.** The ground console, what an operator would have in front of them during a pass |
| `bench/cosmos-guard/` | **COSMOS guard.** The second detection surface: the ground software, not the satellite link. See [docs/GROUND-STATION.md](docs/GROUND-STATION.md) |
| `attacks/` | The exercise scripts |
| `challenges/` | The challenge files and their generators, including the COSMOS credential lab (`cosmos_wordlist.txt`, `cosmos_login.hash`) |
| `Dockerfile`, `start.sh`, `docker-compose.yml` | The packaging |
| `docs/` | The detailed documentation |

**The three pieces travel in one container** because the sensor opens the serial
port exclusively, and with a virtual satellite that port is a pseudo-terminal
that lives inside the container that made it. It is still the same lab in
logical terms, with the sensor exactly in the middle.

### About the keys and passwords in this repository

The console credentials (`operator` / `pwnsat`) and the keys the link uses are
**lab constants, weak on purpose**, and they are part of the exercise. They
protect nothing and they look nothing like what protects a real mission. Do not
reuse them anywhere.

---

## 8. The ground-station track (COSMOS)

The satellite is not the only target. The console that drives it is software too,
and its flaws never cross the link, so the Space IDS cannot see them.
`bench/cosmos-guard` is a second detection surface for the ground software, and
the COSMOS exercises start with a credential lab (an offline wordlist crack) that
gets you into the console. The full track, including the three published findings
in OpenC3 COSMOS, is in [docs/GROUND-STATION.md](docs/GROUND-STATION.md). You run
the attacks against your own COSMOS, installed from OpenC3; this repo ships the
attacker tooling, the detector and the lab plugins (`cosmos/`), never a COSMOS
install. **Install version 7.3.0** (pin `OPENC3_TAG=7.3.0`): it is the release that
still carries the three findings, and 7.4.0 patched them. The install-and-start
steps are **Step 0** of [docs/GROUND-STATION.md](docs/GROUND-STATION.md). All three
CVEs were verified live: see [cosmos/VERIFICATION.md](cosmos/VERIFICATION.md).

```bash
python3 attacks/cosmos/crack_login.py           # recover the console password
cd bench/cosmos-guard && python3 -m pytest -q   # the detections, with exploits
```

---

## 9. Tests

Each piece has its own suite. They are deterministic and run on the host:

```bash
cd bench/sim          && python3 -m pytest -q
cd bench/ids          && python3 -m pytest -q
cd bench/c3           && python3 -m pytest -q
cd bench/cosmos-guard && python3 -m pytest -q
```

What passes, and on which platforms, is in [docs/TESTING.md](docs/TESTING.md).

---

Educational material. Use it only against systems you own or have explicit
authorisation for.
