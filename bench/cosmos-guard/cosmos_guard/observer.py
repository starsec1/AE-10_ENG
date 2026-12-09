"""Runtime harness that stands the CosmosGuard rules up against a live COSMOS.

Three surfaces, the ones the __init__ docstring names:

  config (directory)  a plugin's files, scanned the way COSMOS reads them, for
                      the two path-traversal directives (CVE-2026-147525/147526)
  wire (header)       the first octets of a LENGTH frame, for the impossible
                      declared length (CVE-2026-147510)
  auth (logs)         COSMOS login outcomes, for the online wordlist walk
                      (GS-AUTH-BRUTE) that pairs with the offline crack lab

The guard is the judgement; this file is only the plumbing that hands it real
bytes. Importable (used by the tests) and runnable as a CLI.
"""
from __future__ import annotations
import os
import sys
from .rules import CosmosGuard, Detection


# -- config surface: scan a plugin directory -----------------------------------

def _config_files(root: str) -> list[str]:
    """plugin.txt at the root, plus every .txt under a cmd_tlm directory, which
    is where TEMPLATE_FILE lives. These are the files COSMOS parses on install."""
    out: list[str] = []
    top = os.path.join(root, "plugin.txt")
    if os.path.isfile(top):
        out.append(top)
    for dirpath, _dirs, files in os.walk(root):
        if os.path.basename(dirpath) == "cmd_tlm":
            out += [os.path.join(dirpath, f) for f in files if f.endswith(".txt")]
    return sorted(set(out))


def scan_plugin_dir(root: str, *, max_packet_length: int = 65536):
    """Scan one plugin directory. Returns (guard, detections). config_root is the
    plugin root, so any file the config opens outside it is a finding."""
    root = os.path.abspath(root)
    guard = CosmosGuard(config_root=root, max_packet_length=max_packet_length)
    dets: list[Detection] = []
    for path in _config_files(root):
        with open(path, errors="replace") as fh:
            text = fh.read()
        dets += guard.scan_config(
            text, base_dir=os.path.dirname(path),
            source=os.path.relpath(path, root))
    return guard, dets


# -- wire surface: a LENGTH frame header ---------------------------------------

def check_header(header: bytes, *, bit_offset: int = 0, bit_size: int = 32,
                 max_packet_length: int = 65536, received: int | None = None):
    """Judge one LENGTH header. Returns (guard, detections)."""
    guard = CosmosGuard(config_root="/", max_packet_length=max_packet_length)
    dets = guard.check_telemetry(
        header, bit_offset=bit_offset, bit_size=bit_size, received=received)
    return guard, dets


# -- auth surface: COSMOS login outcomes from a log ----------------------------

def scan_log(lines, *, fail_markers=("Completed 401", "Invalid password",
                                      "AuthError"),
             success_markers=("Completed 200",),
             auth_path="/openc3-api", max_failures: int = 10, window: int = 50):
    """Feed COSMOS log lines to the guard as login outcomes. A short run of
    failures is the wordlist against the live console. Returns (guard, dets)."""
    guard = CosmosGuard(config_root="/", auth_max_failures=max_failures,
                        auth_window=window)
    dets: list[Detection] = []
    for line in lines:
        if auth_path and auth_path not in line:
            continue
        if any(m in line for m in fail_markers):
            dets += guard.observe_login(False, source="console")
        elif any(m in line for m in success_markers):
            dets += guard.observe_login(True, source="console")
    return guard, dets


# -- CLI -----------------------------------------------------------------------

def _main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in ("scan", "header", "logs"):
        print("usage: observer.py scan <plugin_dir>\n"
              "       observer.py header <hex>\n"
              "       observer.py logs [logfile]", file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd == "scan":
        guard, dets = scan_plugin_dir(argv[2])
    elif cmd == "header":
        guard, dets = check_header(bytes.fromhex(argv[2]))
    else:
        src = open(argv[2]) if len(argv) > 2 else sys.stdin
        guard, dets = scan_log(src)
    for d in dets:
        print(d)
    print(f"[{len(dets)} detection(s)]")
    return 1 if dets else 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
