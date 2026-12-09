# COSMOS guard

The second detection surface. The Space IDS (`bench/ids`) watches the link to
the spacecraft and cannot see a flaw inside the ground software, because that
flaw never crosses the link. This watches what the COSMOS console loads and
what it is handed, and raises the same shape of alert, so a student reads one
panel.

Three published OpenC3 COSMOS findings, two surfaces:

| CVE | Surface | Rule | Class |
|---|---|---|---|
| CVE-2026-147525 | config / host | `config-read-traversal` | CWE-22 path traversal |
| CVE-2026-147526 | config / host | `secret-file-traversal` | CWE-22 path traversal |
| CVE-2026-147510 | telemetry / wire | `oversized-declared-length` | CWE-789 unbounded allocation |

The two traversals are one primitive applied to two places a config can name a
file: a path that leaves the plugin tree. The LENGTH finding is the only one the
link IDS could also catch, because it rides a frame; it is the course's bridge
between `length-mismatch` on the satellite side (lab 8) and the ground console.

## Run

```
cd bench/cosmos-guard
python3 -m pytest -q          # or: python3 tests/test_exploits.py
```

Each finding has an exploit that must fire and a benign twin that must stay
silent. Clean input raises nothing, the same property the Space IDS holds.

## What is modelled, and what to confirm

`model.py` is not a reimplementation of OpenC3. It is the two decisions the
vulnerable versions make without a guard: how a config name becomes a path that
is opened, and how a length field becomes a byte count that is read. The guard
adds the check `< 7.4.0` is missing.

Before the lab text names specifics, confirm against the advisories:

- the exact directives that funnel into `ConfigParser#read_file`
  (`READ_FILE_KEYWORDS` is the knob; the detection itself is keyword-agnostic),
- the LENGTH field layout for the mission's interface, and
- each CVSS base score, before any number is quoted as the severity.

## Note on remoteness

CVE-2026-147510 is remote: it rides the telemetry interface. CVE-2026-147525 and
CVE-2026-147526 are reached through loading a crafted config or plugin, which is
the authenticated console surface, not an unauthenticated packet. The lab should
say so rather than call all three "remote".
