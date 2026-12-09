# Architecture

The lab is one satellite, one sensor and one ground console, wired in a line
and running as three processes inside a single container.

```
   attacker / ground station
            │  SPP frames (TCP 5010)
            ▼
   ┌─────────────────┐     pseudo-terminal      ┌──────────────────┐
   │   Space IDS     │ ───────────────────────► │  Virtual FlatSat │
   │  (bench/ids)    │ ◄─────────────────────── │   (bench/sim)    │
   │  inline sensor  │     /tmp/flatsat/tty      │  flight software │
   └─────────────────┘                          └──────────────────┘
            │  reads the same link
            ▼
   ┌─────────────────┐
   │   PWNSAT C3     │   HTTP 8000, the operator's console
   │  (bench/c3)     │
   └─────────────────┘
            Sensor console: HTTP 5011
```

## The three pieces

| Piece | Path | Role |
|---|---|---|
| **Virtual FlatSat** | `bench/sim` | The spacecraft. Its flight software, the telecommands it accepts, the telemetry it downlinks, and the state it keeps (secure link, gate, GPS, flash). |
| **Space IDS** | `bench/ids` | An inline sensor between the ground and the satellite. It classifies every frame in both directions and forwards it untouched. It watches; it does not block. The console on port 5011 shows the alerts. |
| **PWNSAT C3** | `bench/c3` | The ground console an operator sees during a pass: telemetry, command history, status. Served on port 8000. |

## Why one container

A real sensor sits on the wire between the ground modem and the spacecraft. Here
the wire is a pseudo-terminal, and a pty lives in the `/dev/pts` of the process
that opened it. The sensor opens the serial port exclusively, so the sensor and
the satellite have to share a process namespace. Splitting them would mean
teaching the sensor to accept a TCP source, which its CLI does not do. The
logical topology is unchanged: the sensor is still exactly in the middle.

## Ports

| Port | Bound by | What it is |
|---|---|---|
| 8000 | PWNSAT C3 | Ground console (web). Login `operator` / `pwnsat`. |
| 5011 | Space IDS | Sensor console (web) and its `api/state` / `api/rules` JSON. |
| 5010 | Space IDS | The frame link. Attacks connect here; the sensor observes and forwards to the board. A second ground station can also join here. |

An attack with `FLATSAT_HOST=1` sends its SPP frames to `127.0.0.1:5010`, so
everything an attacker does crosses the sensor before it reaches the satellite.

## The wire: CCSDS Space Packet Protocol

Commands and telemetry are CCSDS Space Packet Protocol (SPP) frames. A primary
header carries the version, type, secondary-header flag and APID (the 11-bit
application id that routes the packet), then a sequence field and a length. The
course firmware adds a small application header inside the payload. The sim and
the sensor share one SPP implementation, so what the satellite parses is exactly
what the sensor parsed.

Telecommands the lab uses include RESETC (reboot), SET_THRUSTER, FLASH,
AES_CONFIG (the secure-link switch), GS_MODE (the ground-station gate),
GPS_OVERRIDE, BROADCAST_MSG and the NAV read. A handful are marked critical.

## The secure link, and the board's starting state

The satellite boots with its secure link **on**: telecommands are expected
inside an AES-128 protected frame with a secondary header and a CRC. Cleartext
or malformed frames are visible to the sensor either way, because the sensor
reads the frame before any crypto. The board's boot defaults are the knobs the
exercises turn:

| State | Default at boot | Flag to change it |
|---|---|---|
| Secure link | on | `--no-secure-link` |
| USB debug | off | `--usb-debug` |
| Ground-station gate | down | `--gs-mode` |
| Position | course default | `--position LAT,LON` |

Pass these through `SIM_ARGS` when you bring the lab up (see
[ATTACKS.md](ATTACKS.md)). Some detections only make sense from a particular
starting state, which is the point: encryption hides a malformed or
unauthenticated command from a reader, so the same attack that is caught in the
clear is invisible once the link is doing its job.

## How the sensor decides: two channels

The Space IDS raises alerts from two kinds of evidence.

**Frame rules** read each SPP frame as it passes, in either direction, and need
nothing from the satellite:

- `unknown-apid-rate` — a burst of probes against APIDs that do not exist (recon).
- `duplicate-frame` — the same authenticated frame seen twice (replay).
- `length-mismatch` / `length-underflow` — a declared length that disagrees with
  the frame, or one below the application header (the integer-underflow crash).
- `position-jump` — two NAV fixes further apart than an orbit could travel.
- `sequence-regression`, `refused-command-burst`, `crc-accepted`, `radio-origin-frame`.

**Board-event rules** read events the satellite emits about its own state, on a
dedicated cleartext event channel (APID 0x20). This is how the sensor learns
that a command actually executed, not just that it was sent:

- `unauthenticated-tc` — a critical command executed with the secure link off.
- `secure-link-downgrade` — the link was switched off by telecommand.
- `command-before-auth` — a command ran before the ground-station handshake.
- `flash-read-sweep` — a walk through the flash read window.
- `gate-exemption-chain`, `refused-command-burst`.

A receipt event carries the command's APID, its result, and flags for whether it
executed, whether it was encrypted, whether it carried the secondary header and
whether the CRC was bad. **The event channel format is fixed**, because the same
bytes drive the physical PWNCUBE hardware; changing the struct desyncs the board.

## The ground-station track (COSMOS)

`bench/cosmos-guard` is a second detection surface for the ground software, not
the satellite link. The Space IDS cannot see a flaw inside the ground console,
because that flaw never crosses the link. See
[GROUND-STATION.md](GROUND-STATION.md).
