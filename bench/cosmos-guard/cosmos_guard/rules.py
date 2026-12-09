"""The COSMOS detection set: three findings, two surfaces, one alert shape.

Clean input raises nothing. A benign config and a well-formed frame produce an
empty list, the same property the Space IDS holds and tests assert. An alert
carries the CVE, the CWE class, and the octets or the path that raised it, so
the blue-team report has evidence and not a claim.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import model

# (label, severity, CWE). Severity is the CVSS tier. VulnCheck base scores
# (confirmed): CVE-2026-147510 = 4.5, CVE-2026-147525 = 4.9, CVE-2026-147526
# = 4.9, all CVSS Medium. The two file reads require the admin role (plugin
# install), which is why VulnCheck scored them below the GHSA ratings.
CATALOG = {
    "CVE-2026-147525": ("Config read escaped its directory", "medium", "CWE-22"),
    "CVE-2026-147526": ("SECRET FILE escaped the plugin directory", "medium", "CWE-22"),
    "CVE-2026-147510": ("Telemetry LENGTH declares an impossible packet", "medium", "CWE-789"),
    # Not a CVE: the posture the credential lab turns on. A weak password
    # (CWE-521) behind a login with no attempt limit (CWE-307) is what a
    # wordlist walks through. Only the online walk is visible here; the offline
    # crack of a captured hash leaves nothing to see, which is its own lesson.
    "GS-AUTH-BRUTE": ("Credential brute force on the console", "high", "CWE-307"),
}

#: Keywords whose file argument COSMOS opens through ConfigParser#read_file.
#: This is where CVE-2026-147525 lives. The set is the knob: seed it with the
#: directives the advisory names. The detection itself is keyword-agnostic, so
#: adding one is a one-line change, not a new rule.
READ_FILE_KEYWORDS = frozenset({"READ_FILE", "TEMPLATE_FILE", "INCLUDE", "LOAD"})


@dataclass
class Detection:
    rule: str
    cve: str
    severity: str
    detail: str
    surface: str                 # "config" or "telemetry"
    cwe: str = ""
    #: Wall clock, so the console can sit this next to the lab that caused it.
    ts: float = field(default_factory=time.time)
    #: The path or the octets that raised it, for the report. An alert nobody
    #: can look at is a claim.
    raw: str = ""
    evidence: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return CATALOG.get(self.cve, ("?", "?", "?"))[0]

    def as_dict(self) -> dict:
        return {
            "rule": self.rule, "id": self.cve, "taxonomy": self.cwe,
            "severity": self.severity, "label": self.label, "surface": self.surface,
            "detail": self.detail, "ts": self.ts, "raw": self.raw,
            "evidence": dict(self.evidence),
        }

    def __str__(self) -> str:
        return (f"[{self.severity.upper():8}] {self.surface:9} {self.rule:22} "
                f"{self.cve:16} {self.label}: {self.detail}")


class CosmosGuard:
    def __init__(self, *, config_root: str,
                 max_packet_length: int = 65536,
                 auth_window: int = 50, auth_max_failures: int = 10,
                 read_file_keywords: frozenset[str] = READ_FILE_KEYWORDS) -> None:
        # The one root the operator exposed: the plugin or target tree. Both a
        # read_file and a SECRET FILE name a path inside it, and both findings
        # are that path leaving it.
        self.config_root = config_root
        self.max_packet_length = max_packet_length
        self.auth_window = auth_window
        self.auth_max_failures = auth_max_failures
        self.read_file_keywords = read_file_keywords
        self.reset()

    def reset(self) -> None:
        self.detections: list[Detection] = []
        self._auth_n = 0
        self._recent_auth_fail: list[int] = []

    # -- config surface: CVE-2026-147525 and CVE-2026-147526 ---------------

    def scan_config(self, text: str, *, base_dir: str,
                    source: str = "plugin.txt") -> list[Detection]:
        """Read a plugin or target config the way COSMOS would and flag any
        file it would open outside the directory the operator exposed."""
        before = len(self.detections)
        for line_no, keyword, args in model.parse_config(text):
            if keyword == "SECRET" and args[:1] == ["FILE"] and len(args) >= 3:
                # SECRET FILE <name> <path>: the path is the finding surface.
                self._check_path(
                    args[2], root=self.config_root, base_dir=base_dir,
                    cve="CVE-2026-147526", rule="secret-file-traversal",
                    source=source, line_no=line_no,
                    directive=f"SECRET FILE {args[1]}")
            elif keyword in self.read_file_keywords and args:
                # ConfigParser#read_file: the file argument is what gets opened.
                self._check_path(
                    args[-1], root=self.config_root, base_dir=base_dir,
                    cve="CVE-2026-147525", rule="config-read-traversal",
                    source=source, line_no=line_no, directive=keyword)
        return self.detections[before:]

    def _check_path(self, raw: str, *, root: str, base_dir: str, cve: str,
                    rule: str, source: str, line_no: int, directive: str) -> None:
        resolved = model.resolve_path(base_dir, raw)
        if model.is_within(root, resolved):
            return
        self._fire(rule, cve, "config",
                   f"{directive} opens {resolved}, outside {root}",
                   raw=raw,
                   evidence={"source": source, "line": line_no,
                             "directive": directive, "requested": raw,
                             "resolved": resolved, "root": root})

    # -- telemetry surface: CVE-2026-147510 --------------------------------

    def check_telemetry(self, header: bytes, *, bit_offset: int, bit_size: int,
                        big_endian: bool = True, value_offset: int = 0,
                        bytes_per_count: int = 1, received: int | None = None,
                        source: str = "tlm") -> list[Detection]:
        """Compute the packet length COSMOS would read from this header, and
        refuse it if the field declares more than any real packet on this
        mission. The length is one integer: the guard decides before COSMOS
        reads a single body octet."""
        before = len(self.detections)
        length = model.length_packet_bytes(
            header, bit_offset=bit_offset, bit_size=bit_size,
            big_endian=big_endian, value_offset=value_offset,
            bytes_per_count=bytes_per_count)
        if length > self.max_packet_length:
            ev = {"source": source, "declared": length,
                  "ceiling": self.max_packet_length}
            if received is not None:
                ev["received"] = received
            self._fire("oversized-declared-length", "CVE-2026-147510",
                       "telemetry",
                       f"LENGTH field declares {length} octets, ceiling is "
                       f"{self.max_packet_length}",
                       raw=header[:16].hex(), evidence=ev)
        return self.detections[before:]

    # -- auth surface: the online credential attack (GS-AUTH-BRUTE) ---------

    def observe_login(self, success: bool, *, source: str = "console") -> list[Detection]:
        """One login outcome as it happens. A run of failures in a short window
        is the wordlist being walked against the live console. One or two is a
        tired operator; the window is what tells them apart. The offline crack
        never calls this, which is why it is never seen."""
        before = len(self.detections)
        self._auth_n += 1
        if success:
            return []
        self._recent_auth_fail.append(self._auth_n)
        self._recent_auth_fail = [x for x in self._recent_auth_fail
                                  if self._auth_n - x < self.auth_window]
        if len(self._recent_auth_fail) >= self.auth_max_failures:
            self._fire("credential-brute-force", "GS-AUTH-BRUTE", "auth",
                       f"{len(self._recent_auth_fail)} failed logins within "
                       f"{self.auth_window} attempts",
                       evidence={"source": source,
                                 "failures": len(self._recent_auth_fail),
                                 "window": self.auth_window})
            self._recent_auth_fail.clear()
        return self.detections[before:]

    def scan_auth(self, outcomes, *, source: str = "console") -> list[Detection]:
        """A whole captured auth log at once: outcomes is an iterable of bool,
        True for a successful login."""
        before = len(self.detections)
        for ok in outcomes:
            self.observe_login(bool(ok), source=source)
        return self.detections[before:]

    # ----------------------------------------------------------------------

    def _fire(self, rule: str, cve: str, surface: str, detail: str, *,
              raw: str = "", evidence: dict | None = None) -> None:
        _, severity, cwe = CATALOG.get(cve, ("", "medium", "local"))
        self.detections.append(
            Detection(rule, cve, severity, detail, surface, cwe,
                      time.time(), raw, evidence or {}))

    def report(self) -> str:
        if not self.detections:
            return "no detections. The config loaded clean and no frame overran."
        return "\n".join(str(d) for d in self.detections)
