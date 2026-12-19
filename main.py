"""Deny Everything: The Cat on the Keyboard — r3 entrypoint.

Delivery contract: the finished 1024x1024 frame ships beside this
file as ``cat_keyboard.png``; running this module validates that
asset and copies it byte-for-byte to ``entry.png`` inside
``MAKEFUN_OUTPUT_DIR`` (default ``/output``). Standard library only,
no network, no image re-encoding — the delivered bytes are exactly
the bundled bytes, so what was reviewed is what gets judged.

How the single frame tells the story (four beats, readable at
thumbnail size):

1. The cat sits on the keyboard with one paw still planted on the
   glowing ENTER key — the culprit is caught in the act, not after
   the fact.
2. The other paw points accusingly at the computer mouse: the
   denial. The head shakes "no" and the guilty eyes dart sideways,
   so the body language says *deny everything* while the paw on
   ENTER says otherwise.
3. The monitor shows the damage already done: a mail to the boss
   whose body is keyboard-mash (``asdfghjkl;;;;``), sealed with a
   red SENT TO BOSS stamp. No take-backs.
4. Composition keeps the three story props — ENTER key, pointing
   paw/mouse, SENT stamp — large, high-contrast, and separated, so
   the joke survives being shrunk to a grid thumbnail.

Form gate enforced before and after the copy: a structurally whole
PNG (signature, IHDR first, IEND last, every chunk CRC intact),
exactly 1024x1024, and at most 1 MiB (1,048,576 bytes).
"""

import binascii
import os
import shutil
import struct
from pathlib import Path

ASSET = Path(__file__).resolve().parent / "cat_keyboard.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 1_048_576  # 1 MiB gate limit
# A real 1024x1024 illustrated frame is never a few kilobytes; this
# floor catches placeholder/blank exports that would still parse.
MIN_BYTES = 50_000
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
# PNG chunk framing: 4-byte length + 4-byte type + data + 4-byte CRC.
_CHUNK_HEADER = 8
_CHUNK_CRC = 4


def _walk_chunks(data: bytes) -> list[bytes]:
    """Return the chunk types in order, verifying every CRC.

    Walks the chunk stream after the 8-byte signature instead of
    pattern-matching bytes, so a stray ``IEND`` inside image data
    cannot fake a complete file and a single flipped byte anywhere
    in a chunk is caught by its CRC-32 (computed over type + data,
    per the PNG spec).
    """
    types: list[bytes] = []
    offset = len(PNG_SIGNATURE)
    while offset < len(data):
        if offset + _CHUNK_HEADER + _CHUNK_CRC > len(data):
            raise SystemExit("bundled frame ends mid-chunk (truncated PNG)")
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        chunk_type = data[offset + 4 : offset + 8]
        data_end = offset + _CHUNK_HEADER + length
        crc_end = data_end + _CHUNK_CRC
        if crc_end > len(data):
            raise SystemExit(
                f"bundled frame chunk {chunk_type!r} overruns the file"
            )
        (stored_crc,) = struct.unpack(">I", data[data_end:crc_end])
        actual_crc = binascii.crc32(data[offset + 4 : data_end]) & 0xFFFFFFFF
        if actual_crc != stored_crc:
            raise SystemExit(
                f"bundled frame chunk {chunk_type!r} fails its CRC check"
            )
        types.append(chunk_type)
        offset = crc_end
        if chunk_type == b"IEND":
            break
    return types


def check_png(path: Path) -> None:
    """Enforce the kit form gate on one PNG file, or exit loudly."""
    data = path.read_bytes()
    if data[:8] != PNG_SIGNATURE:
        raise SystemExit(f"bundled frame is not a PNG: {path}")
    if len(data) > MAX_BYTES:
        raise SystemExit(f"bundled frame is {len(data)} bytes, over the 1 MiB gate")
    if len(data) < MIN_BYTES:
        raise SystemExit(
            f"bundled frame is only {len(data)} bytes — too small to be "
            "the finished 1024x1024 illustration"
        )
    chunk_types = _walk_chunks(data)
    if not chunk_types or chunk_types[0] != b"IHDR":
        raise SystemExit("bundled frame does not start with an IHDR chunk")
    if chunk_types[-1] != b"IEND":
        raise SystemExit("bundled frame has no closing IEND chunk")
    if b"IDAT" not in chunk_types:
        raise SystemExit("bundled frame carries no IDAT image data")
    # IHDR payload starts after signature + length + type; width and
    # height are its first two big-endian uint32 fields.
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise SystemExit(
            f"bundled frame is {width}x{height}, expected "
            f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )


def deliver_frame(asset: Path, out_dir: Path) -> Path:
    """Copy the validated asset to ``<out_dir>/entry.png`` verbatim.

    A plain byte copy (never a decode/re-encode) keeps the delivered
    file identical to the reviewed asset. The copy is re-validated
    and compared byte-for-byte, so a short write or a filesystem
    hiccup fails the run instead of shipping a damaged frame.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    delivered_path = out_dir / "entry.png"
    shutil.copyfile(asset, delivered_path)
    check_png(delivered_path)
    if delivered_path.read_bytes() != asset.read_bytes():
        raise SystemExit("delivered frame differs from the bundled frame")
    return delivered_path


def main() -> None:
    # Validate before copying: never deliver a frame that fails the
    # gate, and never let a bad asset masquerade as a copy problem.
    check_png(ASSET)
    output_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    delivered = deliver_frame(ASSET, output_dir)
    print(f"wrote {delivered} ({delivered.stat().st_size} bytes, 1024x1024 PNG)")


if __name__ == "__main__":
    main()
