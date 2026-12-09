# Space IDS — the sensor in the middle of the lab

```
FlatSat  --USB-->  [ Space IDS ]  -->  PWNSAT-C3
```

```sh
./run.sh boards            # which boards this machine has
./run.sh run               # the sensor, inline
./run.sh replay all        # no hardware: the captures against the rules
python3 -m pytest tests/   # 15 tests, the end-to-end one included
```

## Why it is a process and not a box

A USB cable **has no physical midpoint** where you can put a probe without
adding another board. So the sensor takes the serial port exclusively,
classifies every frame and passes it to the console untouched. In logical terms
it sits exactly in the middle, and that is what makes the alert arrive while the
attack is running rather than after it.

**It watches both directions, and that is the point.** Every attack in the
course is something the operator *sends*. A sensor that only looked at
telemetry would see none of them.

**It forwards what it alerts on.** `--mode block` exists to teach the
mitigation, but the default is `detect`: a lab where the attack never lands
teaches nothing, and blocking is a different box with a different failure mode.

**If the sensor dies, C3 is left without data.** That is what an inline IDS
does, not a fault.

## The fifteen rules

| Rule | ID | Severity | What sets it off |
|---|---|---|---|
| `unknown-apid-rate` | UACE-9 | medium | The **rate** of identifiers nobody implements |
| `duplicate-frame` | UACE-7 | high | The same bytes twice |
| `sequence-regression` | UACE-7 | high | A counter that went backwards |
| `length-mismatch` | UACE-8 | high | The declared length disagrees with what arrived |
| `length-underflow` | UACE-8 | high | A length below the header the application subtracts |
| `runt-frame` | UACE-8 | high | Under six octets: there is no primary header to read |
| `unauthenticated-tc` | UACE-2/3 | critical | A critical command executed with the secure link off |
| `position-jump` | UCEB-8 | high | A fix that moved further than the orbit allows |
| `command-before-auth` | UACE-6 | high | A critical command out of order with the ground-station exchange |
| `radio-origin-frame` | PWN-1\* | critical | The board says something arrived **over the air** on a build with no radio |
| `crc-accepted` | PWN-2\* | medium | A frame with a bad CRC that the parser took anyway |
| `refused-command-burst` | PWN-3\* | medium | A burst of refused commands |
| `secure-link-downgrade` | PWN-4\* | critical | The secure-link bit was there and then was not |
| `flash-read-sweep` | PWN-5\* | high | Memory reads walking through offsets |
| `gate-exemption-chain` | PWN-6\* | critical | An exempt command, and the gate dropping right after |

**Every rule carries its defence, and it lives in `pwnsat_ids/knowledge.py`**:
what sets it off, why it matters, how the fault is fixed and which line of the
firmware it is on. The console shows that beside the alert, and
`tests/test_knowledge.py` fails if a rule is added without that explanation. An
alert that names the attack without naming the fix is half an observation.

**The SPARTA identifiers belong to SPARTA.** Mapping an observation onto one of
them is this project's analysis, not an official classification by The Aerospace
Corporation. Rules with no SPARTA equivalent carry an identifier of their own
and **the console marks them with `*`**.

### How `command-before-auth` reads the ordering

The fault is that the spacecraft acts on a command and only afterwards
establishes who sent it. It shows up in two shapes and both are the same
finding:

- **The command runs first, and the ground station identifies itself later.**
  The sensor cannot know at the time, so the command is held and the alert is
  raised at the moment the exchange appears and makes it wrong in hindsight.
- **The command lands inside an open window**, between the challenge going down
  and its answer coming back up. That one is wrong as it happens and is called
  immediately.

A critical command in a capture where no ground-station exchange happens at all
is **not** this finding. It has no credential rather than one out of order, and
`unauthenticated-tc` owns that case. Keeping the two apart is what stops this
rule from firing in every capture and meaning nothing.

### The rule that keeps the no-radio claim honest

`radio-origin-frame` is the one that matters for that promise. The course
firmware holds both SX1262 in reset, so **no frame can arrive over the air**. If
the board reports one, either it is not running the course build, or the event
channel is not coming from the board.

That keeps "nothing radiates" honest for the whole class, not only at the moment
of flashing. Against stock firmware you turn it off with `--stock-firmware`.

> `crc-accepted` can only come from the radio, so on a course build it always
> arrives together with `radio-origin-frame`. The two together are correct, not
> a duplicate.

## The console

`http://127.0.0.1:5011`, standard library and a single file. There is no build
step, because a console that needs compiling is a console that is down while the
class waits.

Two tabs:

**Alerts.** The list on the left, the detail on the right. Opening an alert
shows what the sensor saw, the table of what the board said about that frame,
**the hex dump of the octets that set it off** with the CCSDS primary header
highlighted, why it matters and how it is fixed, with the firmware file and line
where there is one. Filters by severity, direction, rule and text, plus a
timeline of the last 90 seconds.

**What this sensor watches.** All fifteen rules, firing or not, and at the end
**the attacks on the syllabus that this set does not detect**, with what does
cover them. An empty alert list means one of two things, "nothing is happening"
or "nothing is watching", and on a blank screen those look identical. That is
why the inventory is always there.

The page asks only for the new alerts (`api/state?since=n`). With the 600 of a
full run that is 256 octets per poll instead of 242,000, which is the difference
between 0.015 and 14.5 MB a minute.

| Endpoint | What it returns |
|---|---|
| `GET /` | The console |
| `GET /api/state?since=n` | Counters, and the alerts numbered above `n` |
| `GET /api/rules` | The rule inventory and the blind spots |

## The board's event channel

Firmware v1.0.5 emits one event per frame received: APID `0x20`, 15 octets,
**always in the clear** (the IDS must not need the satellite's key) and **over
USB only**. It carries origin, APID, length, sequence, RSSI/SNR, the parse
result, the mission mode and whether the command ran.

**The board reports, it does not judge.** There is no "attack detected" field
and there should not be: detecting belongs to the IDS, which is updated without
reflashing a satellite.

The decoder rejects an event whose format version it does not know, rather than
guessing at the fields.

## How C3 connects

The sensor listens on `127.0.0.1:5010` and **speaks exactly the same framing as
the board**:

```
ground -> satellite   0xAA 0x55 <len:2> <SPP>
satellite -> ground   0xAA <SPP>
```

So C3's `ids` transport is the serial transport with a socket instead of a tty,
and nothing above it changes.

Because that port accepts several clients at once, a second ground station can
attach to the same satellite and the sensor still sees everything.

## Tests

Eleven captures that between them set off the rule set.
`tests/test_replay_coverage.py` fails if a rule arrives without a capture: a
rule with no capture is a claim, and its lab cannot be shown without a board.

| Capture | Alerts |
|---|---|
| `nominal` | **0** |
| `recon` | `unknown-apid-rate`, `refused-command-burst` |
| `replay` | `duplicate-frame` |
| `malformed` | `length-mismatch`, `length-underflow`, `refused-command-burst` |
| `spoof` | `position-jump` |
| `handover` | `command-before-auth` |
| `radio-on` | `radio-origin-frame` |
| `crc` | `crc-accepted`, `radio-origin-frame` |
| `downgrade` | `secure-link-downgrade` |
| `flash-dump` | `flash-read-sweep` |
| `gate-chain` | `gate-exemption-chain` |

> **`command-before-auth` appears in exactly one row, and that row is its own.**
> It used to appear in three, because it fired on the first critical command of
> any capture. A rule that fires everywhere is a rule nobody reads.

> ⚠️ Three more captures, `injection`, `runt` and `regression`, live only in
> `JP-Bootcamp/ids/`. This copy of the lab does not have them yet; `replay.py`
> and the test have to be brought over from that repo.

**Clean traffic produces zero alerts.** It is the hardest property of a
detection set to hold and the easiest to lose, so it is an assertion that runs
on every build.

The three end-to-end tests bring up a pty instead of the board and check what
the slides promise: that the uplink is inspected **and forwarded byte for
byte**, that the downlink reaches the console, and that `block` really does
drop.

## Two defects found while building it

1. **`flush()` on the uplink path.** `serial.flush()` is `tcdrain`: it waits for
   the bytes to leave the UART, which means it waits for the other end. A board
   that stopped reading would have blocked that thread forever, and with it
   **every command after it and all the inspection**. A test that hung is what
   found it. The system buffer is enough; the real confirmation is the board
   answering.
2. **The sensor spun forever on a dead port.** It now gives up after five failed
   reads in a row and says so, instead of hiding the failure from whoever is
   watching the console.

## Still open

- [ ] C3's side of the `ids` transport (today `zmq_link.py` only receives, and
      `send_tc` raises).
- [ ] Real lab captures in `captures/*.bin`, to replace the generated ones.
- [ ] Rules 08-17 (web) and 18-23 (ISL). Out of scope for this course.
- [ ] Hot discovery of several boards, for the ISL case.
