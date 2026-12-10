# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Only contiguous fsync-confirmed nodes become publicly visible."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest

from aegis.core.crypto_audit import CryptographicAuditLedger
from aegis.core.group_commit import WalDurabilityError


class BlockingDisk:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def __call__(self, _fd: int) -> None:
        self.calls += 1
        self.started.set()
        assert self.release.wait(timeout=5), "fsync was not released"


def _commit(ledger: CryptographicAuditLedger, index: int) -> Any:
    return ledger.commit_forensic(
        state_id=f"req-{index}",
        request_bytes=f"request-{index}".encode(),
        response_bytes=f"response-{index}".encode(),
        tenant_id="tenant-a",
    )


def test_unconfirmed_nodes_are_hidden_and_publish_in_commit_order(tmp_path) -> None:
    disk = BlockingDisk()
    with CryptographicAuditLedger(
        str(tmp_path / "audit.jsonl"), signing_key="test-key", fsync_fn=disk
    ) as ledger:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(_commit, ledger, 0)
            assert disk.started.wait(timeout=2)
            second = pool.submit(_commit, ledger, 1)

            # Both commits can be written while the shared fsync is blocked, but
            # neither may become visible as committed chain state.
            assert ledger.chain_snapshot() == []

            disk.release.set()
            first_node = first.result(timeout=2)
            second_node = second.result(timeout=2)

        published = ledger.chain_snapshot()
        assert [node.state_id for node in published] == ["req-0", "req-1"]
        assert published[0].node_hash == first_node.node_hash
        assert published[1].prev_hash == first_node.node_hash
        assert published[1].node_hash == second_node.node_hash
        assert ledger.verify_integrity() == (True, None)


def test_failed_fsync_never_publishes_the_node(tmp_path) -> None:
    def fail(_fd: int) -> None:
        raise OSError(28, "No space left on device")

    with CryptographicAuditLedger(
        str(tmp_path / "audit.jsonl"), signing_key="test-key", fsync_fn=fail
    ) as ledger:
        with pytest.raises(WalDurabilityError):
            _commit(ledger, 99)

        assert ledger.chain_snapshot() == []
        assert ledger.verify_integrity() == (True, None)
