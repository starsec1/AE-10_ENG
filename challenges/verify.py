#!/usr/bin/env python3
"""Check that a challenge file is whole.

Walks the file packet by packet using the length each one declares. If no
octet is left over at the end, the file is well formed.

    python3 challenges/verify.py
"""
import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
HEADER = 6


def walk(path: pathlib.Path) -> int:
    data = path.read_bytes()
    off, total, apids = 0, 0, {}
    while off < len(data):
        if len(data) - off < HEADER:
            print(f"x {path.name}: {len(data) - off} loose octets left at the end")
            return 1
        ident, _seq, declared = struct.unpack(">HHH", data[off:off + HEADER])
        apid = ident & 0x7FF
        end = off + HEADER + declared + 1
        if end > len(data):
            print(f"x {path.name}: the packet at octet {off} declares more than is there")
            return 1
        apids[apid] = apids.get(apid, 0) + 1
        off, total = end, total + 1
    print(f"OK {path.name}: {total} packets, {len(data)} octets, "
          f"{len(apids)} applications, zero octets left over")
    for a in sorted(apids):
        print(f"    0x{a:03X}  {apids[a]:>3} packets")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", nargs="?", default=str(HERE / "03_ccsds_frames.bin"))
    a = ap.parse_args()
    path = pathlib.Path(a.file)
    if not path.exists():
        sys.exit(f"{path} does not exist. Generate it with challenges/generate.py")
    sys.exit(walk(path))


if __name__ == "__main__":
    main()
