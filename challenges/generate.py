#!/usr/bin/env python3
"""Generate the lab's challenge files from the running satellite.

The challenges are real captures of the virtual FlatSat, not files written by
hand: they are recorded by listening to its downlink, so what the student
decodes is exactly what the spacecraft emits.

    python3 challenges/generate.py             # with the lab up
    python3 challenges/generate.py --packets 40
"""
import argparse
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "attacks"))

from lib.flatsat import FlatSat  # noqa: E402


def capture(target: pathlib.Path, wanted: int, timeout: float) -> None:
    packets = []
    with FlatSat(verbose=False) as fsat:
        deadline = time.time() + timeout
        while len(packets) < wanted and time.time() < deadline:
            packets.extend(fsat.listen(2.0))
    if not packets:
        sys.exit("no frame arrived. Is the lab up?")
    packets = packets[:wanted]
    target.write_bytes(b"".join(p.raw for p in packets))

    apids = sorted({p.apid for p in packets})
    print(f"{target.name}: {len(packets)} packets, {target.stat().st_size} octets, "
          f"{len(apids)} distinct applications")
    for a in apids:
        n = sum(1 for p in packets if p.apid == a)
        print(f"    0x{a:03X}  {n:>3} packets")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--packets", type=int, default=28,
                    help="how many packets to keep (28 by default)")
    ap.add_argument("--timeout", type=float, default=60.0,
                    help="most seconds spent listening")
    ap.add_argument("--out", default=str(HERE / "03_ccsds_frames.bin"))
    a = ap.parse_args()
    capture(pathlib.Path(a.out), a.packets, a.timeout)


if __name__ == "__main__":
    main()
