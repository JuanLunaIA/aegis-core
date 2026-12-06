#!/usr/bin/env python3
# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Extract content-addressed attachments from an Aegis capture spool.

The gateway writes attachments to a pre-opened append-only spool so its seccomp
profile can keep forbidding new file opens in the request path. This offline
tool materialises each frame as ``<out>/<sha256>`` after re-hashing the bytes.
It never trusts a filename from the spool and never follows a path.

Usage:
    python tools/extract_capture_attachments.py --spool /var/lib/aegis/attachments.spool \
        --out /var/lib/aegis/attachments
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

MAGIC = b"AEGIS-CAPTURE-SPOOL-V1\n"
MAX_FRAME_BYTES = 64 * 1024 * 1024


def read_frames(path: Path) -> Iterator[tuple[str, bytes]]:
    data = Path(path).read_bytes()
    if not data.startswith(MAGIC):
        raise ValueError("not an Aegis capture spool")
    position = len(MAGIC)
    while position < len(data):
        if len(data) - position < 4:
            raise ValueError("truncated frame length")
        header_length = int.from_bytes(data[position : position + 4], "big")
        position += 4
        if header_length <= 0 or header_length > 64 * 1024:
            raise ValueError("invalid frame header length")
        if position + header_length > len(data):
            raise ValueError("truncated frame header")
        header = json.loads(data[position : position + header_length])
        position += header_length
        size = header.get("size")
        digest = header.get("digest")
        if not isinstance(size, int) or not isinstance(digest, str):
            raise ValueError("invalid frame header")
        if size < 0 or size > MAX_FRAME_BYTES or position + size > len(data):
            raise ValueError("invalid frame size")
        blob = data[position : position + size]
        position += size
        actual = hashlib.sha256(blob).hexdigest()
        if actual != digest or len(actual) != 64:
            raise ValueError("attachment digest mismatch")
        yield digest, blob


def extract(spool: Path, out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    for digest, blob in read_frames(spool):
        destination = out / digest
        if not destination.exists():
            destination.write_bytes(blob)
            destination.chmod(0o600)
            written += 1
    return written


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spool", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        count = extract(args.spool, args.out)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
        return 2
    print(f"extracted {count} new attachment(s) into {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
