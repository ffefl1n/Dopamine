#!/usr/bin/env python3
"""Replace Sileo 2.5.1's four KVC lookups of "_badge" with "bounds".

iOS 27.2.1's private _UITabButton no longer has the _badge key, so Sileo's
value(forKey: "_badge") raises NSUnknownKeyException and aborts on launch.
"bounds" is the same length (6 bytes), so only the three inline string
instructions at each site change. The file still has to be re-signed after
this script runs.
"""

import pathlib
import sys

OFFSETS = (0x33994, 0x37690, 0x37FF4, 0x385A4)
OLD = bytes.fromhex("e04b8cd2208cacf2e0acccf2")
NEW = bytes.fromhex("40ec8dd2a0ceadf2806ccef2")
PERSONA_OFFSETS = (0x9EA4, 0x170110)
PERSONA_PATCH = b"\x00\x00\x80\x52"


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} Sileo", file=sys.stderr)
        return 2
    path = pathlib.Path(sys.argv[1])
    data = bytearray(path.read_bytes())
    if data[:4] != b"\xcf\xfa\xed\xfe":
        print("unexpected Mach-O magic", file=sys.stderr)
        return 1
    for offset in PERSONA_OFFSETS:
        if data[offset : offset + 4] != PERSONA_PATCH:
            print(f"persona patch missing at {offset:#x}", file=sys.stderr)
            return 1
    for offset in OFFSETS:
        current = bytes(data[offset : offset + len(OLD)])
        if current == NEW:
            continue
        if current != OLD:
            print(f"unexpected instructions at {offset:#x}: {current.hex()}", file=sys.stderr)
            return 1
        data[offset : offset + len(NEW)] = NEW
    path.write_bytes(data)
    print(f"patched {len(OFFSETS)} Sileo _badge sites in {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
