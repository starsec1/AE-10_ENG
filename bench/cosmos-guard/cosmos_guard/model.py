"""Just enough of the COSMOS code paths to show where each flaw is.

These are not reimplementations of OpenC3. They are the two decisions the real
code makes without a guard: how it turns a config-supplied name into a path it
opens, and how it turns a length field into a byte count it reads. The guard in
rules.py adds the check the vulnerable versions are missing.

Confirm the exact directives and the LENGTH field layout against the advisory
before the lab text names them: this models the class of each flaw, which is
what the detection keys on, not a byte-for-byte copy of < 7.4.0.
"""
from __future__ import annotations

import os


# -- CVE-2026-147525 / 147526: how a config name becomes a path --------------

def resolve_path(base_dir: str, raw: str) -> str:
    """ConfigParser#read_file, in spirit: an absolute path is taken as given,
    a relative one is joined to the directory of the config being parsed. The
    vulnerable versions stop here. They never ask whether the result is still
    inside the tree the operator meant to expose, which is the whole finding."""
    raw = raw.strip().strip('"').strip("'")
    if os.path.isabs(raw):
        return os.path.normpath(raw)
    return os.path.normpath(os.path.join(base_dir, raw))


def is_within(root: str, resolved: str) -> bool:
    """The check the fix adds: the opened path must stay under the root. This
    is what both path-traversal findings come down to."""
    root = os.path.normpath(os.path.abspath(root))
    resolved = os.path.normpath(os.path.abspath(resolved))
    return resolved == root or resolved.startswith(root + os.sep)


def parse_config(text: str) -> list[tuple[int, str, list[str]]]:
    """Split a COSMOS-style config into (line number, keyword, args). Quotes
    group a value with spaces; `#` starts a comment; blank lines drop out."""
    out: list[tuple[int, str, list[str]]] = []
    for n, line in enumerate(text.splitlines(), start=1):
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        tokens = _tokenize(body)
        if tokens:
            out.append((n, tokens[0].upper(), tokens[1:]))
    return out


def _tokenize(line: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    quote = ""
    for ch in line:
        if quote:
            if ch == quote:
                quote = ""
            else:
                buf.append(ch)
        elif ch in "\"'":
            quote = ch
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


# -- CVE-2026-147510: how a length field becomes a byte count ----------------

def extract_uint(header: bytes, bit_offset: int, bit_size: int,
                 big_endian: bool = True) -> int:
    """Read an unsigned integer of bit_size bits at bit_offset from the header,
    MSB-first bit numbering, the way COSMOS's BinaryAccessor does."""
    total_bits = len(header) * 8
    if bit_offset < 0 or bit_size <= 0 or bit_offset + bit_size > total_bits:
        raise ValueError("length field runs past the header")
    whole = int.from_bytes(header, "big")
    shift = total_bits - (bit_offset + bit_size)
    field = (whole >> shift) & ((1 << bit_size) - 1)
    if not big_endian and bit_size % 8 == 0:
        field = int.from_bytes(field.to_bytes(bit_size // 8, "big"), "little")
    return field


def length_packet_bytes(header: bytes, *, bit_offset: int, bit_size: int,
                        big_endian: bool = True, value_offset: int = 0,
                        bytes_per_count: int = 1) -> int:
    """LengthProtocol, in spirit: read the field, scale it, add the fixed
    offset, and that many bytes is what COSMOS will read for this packet. The
    vulnerable versions read that many with nothing bounding the field, so a
    maxed field is a read the size of the field's whole range. Note this is a
    plain integer: deciding the count costs nothing, which is exactly why the
    guard can stand in front of the allocation that does cost."""
    field = extract_uint(header, bit_offset, bit_size, big_endian)
    return field * bytes_per_count + value_offset
