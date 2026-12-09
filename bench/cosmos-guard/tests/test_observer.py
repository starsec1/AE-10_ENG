"""The observer harness across its three surfaces, each with its benign twin."""
import os
import struct

from cosmos_guard.observer import scan_plugin_dir, check_header, scan_log

TARGETS = os.path.join(os.path.dirname(__file__), "..", "..", "..", "cosmos", "target")


def _plugin(name):
    return os.path.join(TARGETS, name)


# -- config surface ------------------------------------------------------------

def test_template_leak_plugin_flags_147525():
    _g, dets = scan_plugin_dir(_plugin("pwnsat-template-leak"))
    assert [d.cve for d in dets] == ["CVE-2026-147525"]


def test_secret_leak_plugin_flags_147526():
    _g, dets = scan_plugin_dir(_plugin("pwnsat-secret-leak"))
    assert [d.cve for d in dets] == ["CVE-2026-147526"]


def test_benign_plugin_is_silent():
    _g, dets = scan_plugin_dir(_plugin("pwnsat-benign"))
    assert dets == []


# -- wire surface --------------------------------------------------------------

def test_impossible_length_flags_147510():
    _g, dets = check_header(struct.pack(">I", 0xFFFFFFFF))
    assert len(dets) == 1 and dets[0].cve == "CVE-2026-147510"


def test_normal_length_is_silent():
    _g, dets = check_header(struct.pack(">I", 40))
    assert dets == []


# -- auth surface --------------------------------------------------------------

def test_login_flood_flags_brute_force():
    lines = ["Completed 401 Unauthorized /openc3-api/plugins"] * 12
    _g, dets = scan_log(lines)
    assert len(dets) == 1 and dets[0].cve == "GS-AUTH-BRUTE"


def test_few_failures_are_silent():
    _g, dets = scan_log(["Completed 401 Unauthorized /openc3-api/x"] * 3)
    assert dets == []
