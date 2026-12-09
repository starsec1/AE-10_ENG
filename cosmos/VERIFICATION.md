# COSMOS ground-station track: verification record

Everything below was run against a real OpenC3 COSMOS 7.3.0 stack (the published
vulnerable version, patched in 7.4.0), not a mock. COSMOS is installed by the
student from OpenC3; this repo ships only the Starsec lab code (MIT). The stack
ran on Docker (Colima, arm64) and the same checks pass on amd64.

Date: 2026-12-09. Reporter of the three CVEs: r0r0x-xx (VulnCheck-assigned).

## Environment

- OpenC3 COSMOS 7.3.0, 9 containers, web UI on localhost:2900.
- `OPENC3_SERVICE_PASSWORD=Operator!2026` (the value the crack lab recovers).
- `AuthModel.verify('Operator!2026')` returns `true` in the cmd-tlm-api
  container: the service password is accepted verbatim as an admin API token.

## Credential tie-in (lab 13 setup)

- `attacks/cosmos/crack_login.py` recovers `Operator!2026` from the 20k
  wordlist at line 15700 in 0.011 s (offline SHA256).
- That password authenticates the admin API: `GET /openc3-api/plugins?scope=DEFAULT`
  with `Authorization: Operator!2026` returns 200 and lists the installed
  plugins; a wrong password returns 401.
- Note carried into GROUND-STATION.md: COSMOS's own admin-UI password is
  Argon2id, which resists a wordlist. The SHA256 crack is the recovery exercise;
  the service password is the real API token.

## CVE-2026-147525: TEMPLATE_FILE path traversal (config, host side)

- Plugin `pwnsat-template-leak` declares `TEMPLATE_FILE /etc/passwd`.
- `install_plugin.py` authenticates, uploads (phase 1), installs (phase 2). The
  PWNLEAK target and its microservices come up, so ConfigParser#read_file ran.
- Exfil: `get_cmd PWNLEAK LEAK` returns the command template = base64(/etc/passwd).
  Observed 744 bytes, first line `root:x:0:0:root:/root:/bin/sh`.
- Detection: `observer.py scan pwnsat-template-leak` -> 1 finding, CVE-2026-147525.

## CVE-2026-147526: SECRET FILE path traversal (config, host side)

- Plugin `pwnsat-secret-leak` declares `SECRET FILE LEAK /etc/passwd LEAK_ENV`.
- On install the PWNSECRET interface microservice starts, which requires
  Secrets#setup's `File.read('/etc/passwd')` to succeed (a missing file raises
  and the interface would not start).
- Exfil is less direct than 147525: the bytes become a secret/ENV the interface
  uses, not a value a reader fetches back by API. The read itself is confirmed by
  the running interface and by the direct-sink probe. Documented as such.
- Detection: `observer.py scan pwnsat-secret-leak` -> 1 finding, CVE-2026-147526.

## CVE-2026-147510: LENGTH memory exhaustion (telemetry, on wire)

- Plugin `pwnsat-dos-interface` declares a LENGTH tcpip_server interface on 38880
  with no max_length.
- `length_dos.py` (run against the interface port) sends a 32-bit length of
  0xFFFFFFFF then streams filler. Measured: interface microservice RSS went from
  70 MB to 2.2 GB after ~2.15 GB streamed, then the socket closed (broken pipe).
  COSMOS buffered the body toward an impossible 4 GiB packet.
- Detection: `observer.py header ffffffff...` -> 1 finding, CVE-2026-147510; a
  normal 40-octet length is silent.

## Detection summary (bench/cosmos-guard)

| Surface | Input | Result |
|---|---|---|
| config (dir) | pwnsat-template-leak | CVE-2026-147525 |
| config (dir) | pwnsat-secret-leak | CVE-2026-147526 |
| config (dir) | pwnsat-dos-interface | silent (wire-surface finding) |
| config (dir) | pwnsat-benign | silent |
| wire (header) | 0xFFFFFFFF | CVE-2026-147510 |
| wire (header) | length 40 | silent |
| auth (logs) | 12 failed logins | GS-AUTH-BRUTE |
| auth (logs) | 3 failed logins | silent |

- Severities are CVSS Medium, matching VulnCheck: 147510 = 4.5, 147525 = 4.9,
  147526 = 4.9. The two file reads require the admin role (plugin install), which
  is why they are 4.9 and not the advisory ratings.
- Tests: `python3 -m pytest` in bench/cosmos-guard -> 21 passed.
