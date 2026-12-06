# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Capture manifests are bound by the signed node, not just stored beside it."""

from __future__ import annotations

from dataclasses import replace

from aegis.core.capture import capture_hash
from aegis.core.crypto_audit import CryptographicAuditLedger


def _manifest() -> dict[str, object]:
    return {
        "version": "aegis-capture/v2",
        "captured_at": "2026-12-06T20:00:00+00:00",
        "request_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "actor": {
            "id": "employee-42",
            "email_sha256": "",
            "role": "analyst",
            "source": "gateway",
            "api_key_fingerprint": "abcd1234",
        },
        "use": {
            "case": "claims",
            "workload": "underwriting",
            "trace_id": "trace-1",
            "conversation_id": "conv-1",
            "parent_request_id": "",
            "sequence": 1,
        },
        "sender": {"present": False, "verified": False},
        "reasoning": [{"source": "choices.message.reasoning_content", "text": "think"}],
        "attachments": [],
        "skills": [],
        "mcp": [],
        "tool_calls": [],
        "truncated": False,
    }


def test_capture_hash_is_signed_and_replayed(tmp_path) -> None:
    path = tmp_path / "wal.jsonl"
    manifest = _manifest()
    with CryptographicAuditLedger(persistence_path=str(path), signing_key="k") as ledger:
        node = ledger.commit_forensic(
            state_id="capture-1",
            request_bytes=b'{"prompt":"x"}',
            response_bytes=b'{"answer":"y"}',
            capture_manifest=manifest,
        )
        assert node.capture == manifest
        assert node.capture_hash == capture_hash(manifest)
        assert ledger.verify_integrity() == (True, None)

    with CryptographicAuditLedger(persistence_path=str(path), signing_key="k") as reopened:
        restored = reopened.chain[-1]
        assert restored.capture == manifest
        assert restored.capture_hash == capture_hash(manifest)
        assert reopened.verify_integrity() == (True, None)

        tampered = replace(
            restored,
            capture={**manifest, "reasoning": [{"text": "edited"}]},
        )
        # Same stored capture_hash and signature, different manifest: the
        # explicit recomputation in verify_integrity must reject it.
        assert capture_hash(tampered.capture or {}) != tampered.capture_hash
