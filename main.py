"""Deny Everything: The Cat on the Keyboard entry (r3).

Ships the finished frame as cat_keyboard.png beside this file and
copies it to entry.png in MAKEFUN_OUTPUT_DIR (default /output),
using only the standard library.

The gag: the cat's paw is still planted on the glowing ENTER key,
the screen reads "TO: BOSS / asdfghjkl;;;;" under a red SENT stamp,
and the cat — head shaking "no", guilty eyes darting — points its
other paw at the computer mouse. Blame the mouse.

Form assertions (the kit gate): the delivered file must be a whole
PNG, exactly 1024x1024 pixels, at most 1 MiB (1,048,576 bytes).
"""

import os
import shutil
import struct
from pathlib import Path

ASSET = Path(__file__).resolve().parent / "cat_keyboard.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 1_048_576  # 1 MiB gate limit
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024


def check_png(path: Path) -> None:
    data = path.read_bytes()
    if data[:8] != PNG_SIGNATURE:
        raise SystemExit(f"bundled frame is not a PNG: {path}")
    if len(data) > MAX_BYTES:
        raise SystemExit(f"bundled frame is {len(data)} bytes, over the 1 MiB gate")
    # IHDR is the first chunk: 8-byte signature, 4-byte length,
    # 4-byte type, then width and height as big-endian uint32.
    if data[12:16] != b"IHDR":
        raise SystemExit("bundled frame has no IHDR chunk")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise SystemExit(
            f"bundled frame is {width}x{height}, expected "
            f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )
    if b"IEND" not in data[-32:]:
        raise SystemExit("bundled frame has no IEND chunk (truncated PNG)")


def main() -> None:
    check_png(ASSET)
    out_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "entry.png"
    shutil.copyfile(ASSET, target)
    check_png(target)
    if target.stat().st_size != ASSET.stat().st_size:
        raise SystemExit("delivered frame size does not match the bundled frame")
    print(f"wrote {target} ({target.stat().st_size} bytes, 1024x1024 PNG)")


if __name__ == "__main__":
    main()
