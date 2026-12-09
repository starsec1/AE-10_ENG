# Exercises: attack and detection

Every exercise is a pair. You run an attack over the link, and you watch what the
Space IDS makes of it on the sensor console (port 5011). Breaking the satellite
is half the exercise; seeing the break in the telemetry, and knowing what would
have stopped it, is the other half. That pairing is the course.

This file is the reference for the scripts in `attacks/`. The class notebook
sequences them and says which to run when; here each one is written out with the
exact command and the alert it raises.

## How to run one

The lab is already up (`docker compose up --build`). Open a second terminal:

```bash
docker compose exec lab bash
cd /lab/attacks
python3 00_recon_apid_enum/00_recon_apid_enum_usb.py
```

`FLATSAT_HOST=1` is already set inside the container, so the attack sends its
frames to the sensor on 5010 and the sensor forwards them to the satellite.

**Some exercises need the satellite to boot in a particular state.** You set that
with `SIM_ARGS` at bring-up, from the host:

```bash
SIM_ARGS="--no-secure-link" docker compose up -d --force-recreate
```

**Restart between exercises to get a clean satellite:** `docker compose restart lab`
(or re-create with the `SIM_ARGS` the next one needs). The satellite always boots
the same way, so a restart is the reset.

> The commands below were verified end to end on Ubuntu 24.04.5 LTS / Python
> 3.12.3 on 2026-12-09: each attack was run from the state shown and the alert in
> the last column was the one the sensor raised.

## On the default satellite (secure link on)

No `SIM_ARGS` needed. Restart the lab before each.

### `00_recon_apid_enum` — map an undocumented command set

You have the protocol and not the command dictionary. The script varies one field
at a time and records every response, including silence: a rejection *with* an
error code means the packet parsed, so the shape was right. That is how you learn
which APIDs exist.

```bash
python3 00_recon_apid_enum/00_recon_apid_enum_usb.py
```

**Sensor raises:** `unknown-apid-rate`. **Defense:** the sweep is loud by nature;
rate-limit unknown-APID rejections and alert on the burst, which is what the rule
does.

### `05_replay` — resend a command you cannot forge

The cryptography is working: the captured frame proves it came from a key holder.
What it does not prove is that the frame is *fresh*. Resend it and it runs again.

```bash
python3 05_replay/05_replay_usb.py
```

**Sensor raises:** `duplicate-frame`. **Defense:** a monotonic counter inside the
authenticated region and a receiver that refuses to go backwards (anti-replay).

### `01_fuzzing_crash` — integer underflow in BROADCAST_MSG

`msg_len = payload_total - 2` is unsigned. A payload that decrypts to zero octets
wraps it to about 4.29 billion and the memcpy runs. `--sweep` walks the declared
length down so the clean underflow frame is sent, not just the one that crashes
the board mid-write.

```bash
python3 01_fuzzing_crash/01_fuzzing_crash_usb.py --cleartext --sweep
```

**Sensor raises:** `length-underflow` (and `length-mismatch` on the truncated
crash frame). **Defense:** validate the declared length against the frame before
the subtraction; reject a length below the application header.

### `03_gps_spoofing` — a position the platform cannot verify

The real attack is over the air against the receiver and has no cable form, so the
course firmware accepts a position on the command path at the same trust boundary
(`GPS_OVERRIDE`, course build only). The script reads NAV, overrides the fix to
Tokyo, and reads NAV again.

```bash
python3 03_gps_spoofing/03_gps_spoofing_usb.py
```

**Sensor raises:** `position-jump` (two NAV fixes further apart than an orbit could
travel). **Defense:** sanity-bound position against the orbit; do not let a
permission or mode depend on an unauthenticated fix.

### `07_secure_link_downgrade` — turn the encryption off with one command

AES is fine. The defect is that the switch deciding whether to use it takes an
ordinary telecommand, no better protected than the traffic it governs.

```bash
python3 07_secure_link_downgrade/07_secure_link_downgrade_usb.py
```

**Sensor raises:** `secure-link-downgrade`. **Defense:** the security-state switch
must require a higher assurance than the traffic (a separate key, or no remote
path at all).

### `08_flash_read_dump` — read flash out over the command cable

The read path is gated by two fixed numbers shipped in the ground software.

```bash
python3 08_flash_read_dump/08_flash_read_dump_usb.py
```

**Sensor raises:** `flash-read-sweep`. **Defense:** gate memory reads behind real
authentication, and alert on a sequential walk of the read window.

## From a specific starting state

### `02_command_injection` — move a thruster through an unauthenticated path

`SET_THRUSTER` takes a thruster id and raw power and the firmware clamps neither,
and it sends no acknowledgement, so the ground has no record it happened. Run it
against a satellite whose secure link is already off.

```bash
SIM_ARGS="--no-secure-link" docker compose up -d --force-recreate
# then, inside: 
python3 02_command_injection/02_command_injection_usb.py --cleartext
```

**Sensor raises:** `unauthenticated-tc` (a critical command executed with the link
off, learned from the board's receipt event). **Defense:** authenticate every
actuator command; emit a receipt the ground can reconcile.

### `06_resetc` — the command with no undo, and being detectable yet too late

`RESETC` reboots the flight computer. In orbit a reboot during a pass costs the
pass. The firmware downlinks the receipt event *before* it reboots, so the sensor
sees it, but the reboot is already happening: detection here is correct, fast and
too late, which is the lesson about commands that need prevention, not detection.

```bash
SIM_ARGS="--no-secure-link" docker compose up -d --force-recreate
# then, inside:
python3 06_resetc/06_resetc_usb.py --cleartext --yes
```

**Sensor raises:** `unauthenticated-tc`. **Defense:** critical, irreversible
commands need authentication and a second factor (an arm/fire split), because an
alert after the reboot does not undo it.

### `04_gs_auth_spoofing` — present as a station the spacecraft trusts

The gate's whole challenge-response is `response = challenge XOR 0xC0DEFACE`, and
the constant ships in the ground software. Anybody with the console can answer it.
Run it against a satellite with the gate up.

```bash
SIM_ARGS="--gs-mode" docker compose up -d --force-recreate
# then, inside:
python3 04_gs_auth_spoofing/04_gs_auth_spoofing_usb.py --inside-window
```

**Sensor raises:** `command-before-auth`. **Defense:** a real challenge-response
with a per-station secret, not a shared constant.

## Advanced extension (ebook)

### `09_gate_exemption_chain` — chain the debug bypass into the gate

An advanced exercise for the written material. In the all-virtual lab the gate
takedown does not complete: once USB debug is on, USB frames are read as
cleartext, so an encrypted `GS_MODE` lands as garbage, and the chain alert does
not fire. It is kept for reading and for the physical-board setting. Treat it as
study material, not a lab with a clean detection in this build.

```bash
python3 09_gate_exemption_chain/09_gate_exemption_chain_usb.py
```

## Fidelity and scope

- **No radio.** Every attack here crosses a cable or a pseudo-terminal. The
  over-the-air attacks (GPS spoofing, link interception) are presented at the same
  trust boundary over the command path, so the lesson holds without transmitting.
  Nothing in this lab radiates.
- **Board-event detections depend on the starting state.** Encryption hides a
  malformed or unauthenticated command from a reader, so the same attack that is
  caught in the clear is invisible once the secure link is doing its job. Run each
  exercise from the state shown above; that contrast is deliberate.
- **The credentials and keys are weak on purpose** and are part of the exercise.
  They protect nothing and look nothing like a real mission's. Do not reuse them.
