# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""The gateway attachment spool survives a no-new-opens request path."""

from __future__ import annotations

import hashlib

from aegis.core.capture import CaptureSpool


def test_spool_append_is_ordered_and_reopenable(tmp_path) -> None:
    spool_path = tmp_path / "attachments.spool"
    first = b"\x89PNG\r\n\x1a\nfirst"
    second = b"<\x00binary>second"
    spool = CaptureSpool(spool_path)
    digest_one, token_one = spool.put(first)
    digest_two, token_two = spool.put(second)
    spool.close()

    assert digest_one == hashlib.sha256(first).hexdigest()
    assert digest_two == hashlib.sha256(second).hexdigest()
    assert token_one.startswith("spool:")
    assert token_two.startswith("spool:")
    assert int(token_one.split(":")[1]) < int(token_two.split(":")[1])

    reopened = CaptureSpool(spool_path)
    try:
        digest_three, token_three = reopened.put(b"third")
    finally:
        reopened.close()
    assert digest_three == hashlib.sha256(b"third").hexdigest()
    assert int(token_three.split(":")[1]) > int(token_two.split(":")[1])

    raw = spool_path.read_bytes()
    assert raw.startswith(CaptureSpool.MAGIC)
    assert first in raw
    assert second in raw
    assert b"third" in raw
