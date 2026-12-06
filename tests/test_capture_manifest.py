# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Per-call capture: attachments, skills, MCP and tool use."""

from __future__ import annotations

import base64
import hashlib
import json
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.core.capture import (
    CAPTURE_VERSION,
    CaptureSignatureError,
    CaptureStore,
    canonical_capture,
    capture_hash,
    extract_capture_manifest,
    sender_statement,
)


def _request() -> dict[str, object]:
    return {
        "model": "gpt-test",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "read this"},
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": "data:image/png;base64,"
                            + base64.b64encode(b"\x89PNG\r\n\x1a\npayload").decode()
                        },
                    },
                ],
            }
        ],
        "skills": [{"name": "claims-review", "version": "1.2"}],
        "mcp_servers": [
            {
                "name": "crm",
                "url": "https://mcp.example.test/sse",
                "transport": "sse",
                "api_key": "sk-do-not-store-this",
                "tools": [{"name": "lookup_customer"}],
            }
        ],
    }


def _response() -> dict[str, object]:
    return {
        "choices": [
            {
                "message": {
                    "tool_calls": [
                        {
                            "function": {
                                "name": "claims-review",
                                "arguments": '{"claim":"A-1"}',
                            }
                        },
                        {
                            "function": {
                                "name": "lookup_customer",
                                "arguments": '{"id":"cust-9"}',
                            }
                        },
                    ]
                }
            }
        ]
    }


def test_capture_manifest_persists_attachment_and_metadata(tmp_path) -> None:
    store = CaptureStore(tmp_path / "attachments")
    manifest = extract_capture_manifest(
        json.dumps(_request()).encode(), json.dumps(_response()).encode(), store=store
    )
    assert manifest is not None
    assert manifest["version"] == CAPTURE_VERSION
    assert len(manifest["attachments"]) == 1
    attachment = manifest["attachments"][0]
    assert attachment["kind"] == "inline"
    assert attachment["media_type"] == "image/png"
    assert attachment["sha256"] == hashlib.sha256(b"\x89PNG\r\n\x1a\npayload").hexdigest()
    stored = tmp_path / attachment["storage"]
    assert stored.read_bytes() == b"\x89PNG\r\n\x1a\npayload"
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600

    assert manifest["skills"] == [
        {"name": "claims-review", "version": "1.2", "source": "skills", "used": True}
    ]
    assert manifest["mcp"][0]["name"] == "crm"
    assert manifest["mcp"][0]["host"] == "mcp.example.test"
    assert manifest["mcp"][0]["used"] is True
    assert manifest["mcp"][0]["tools"] == ["lookup_customer"]
    assert manifest["mcp"][0]["api_key_fingerprint"]
    assert len(manifest["tool_calls"]) == 2
    assert manifest["tool_calls"][0]["name"] == "claims-review"
    assert manifest["tool_calls"][0]["arguments"] == '{"claim":"A-1"}'

    rendered = canonical_capture(manifest)
    assert b"sk-do-not-store-this" not in rendered
    assert b"super-secret" not in rendered
    assert capture_hash(manifest) == capture_hash(manifest)


def test_capture_manifest_rejects_non_json_without_breaking_the_record() -> None:
    assert extract_capture_manifest(b"not json") is None


def test_capture_manifest_deduplicates_the_same_attachment(tmp_path) -> None:
    data_url = "data:text/plain;base64," + base64.b64encode(b"same").decode()
    request = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": data_url}},
                    {"type": "image_url", "image_url": {"url": data_url}},
                ],
            }
        ]
    }
    manifest = extract_capture_manifest(json.dumps(request).encode(), store=CaptureStore(tmp_path))
    assert manifest is not None
    assert len(manifest["attachments"]) == 1


def test_capture_manifest_records_actor_use_reasoning_and_sender_signature(
    tmp_path,
) -> None:
    request_bytes = json.dumps(_request()).encode()
    response = _response()
    response["choices"][0]["message"]["reasoning_content"] = "Consider the claim policy."
    response["usage"] = {"reasoning_tokens": 12}
    timestamp = "2026-12-06T20:00:00+00:00"
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    actor = {
        "id": "employee-42",
        "email_sha256": hashlib.sha256(b"ana@example.test").hexdigest(),
        "role": "analyst",
        "source": "gateway",
        "api_key_fingerprint": "",
    }
    use = {
        "case": "claims",
        "workload": "underwriting",
        "trace_id": "trace-1",
        "conversation_id": "conv-1",
        "parent_request_id": "parent-1",
        "sequence": 7,
    }
    statement = sender_statement(hashlib.sha256(request_bytes).hexdigest(), actor, use, timestamp)
    headers = {
        "x-aegis-actor-id": "employee-42",
        "x-aegis-actor-email": "ana@example.test",
        "x-aegis-actor-role": "analyst",
        "x-aegis-use-case": "claims",
        "x-aegis-workload": "underwriting",
        "x-aegis-trace-id": "trace-1",
        "x-aegis-conversation-id": "conv-1",
        "x-aegis-parent-request-id": "parent-1",
        "x-aegis-use-sequence": "7",
        "x-aegis-sender-timestamp": timestamp,
        "x-aegis-sender-public-key": base64.b64encode(public).decode(),
        "x-aegis-sender-signature": base64.b64encode(private.sign(statement)).decode(),
    }
    manifest = extract_capture_manifest(
        request_bytes,
        json.dumps(response).encode(),
        store=CaptureStore(tmp_path),
        context={"headers": headers},
    )
    assert manifest is not None
    assert manifest["actor"]["id"] == "employee-42"
    assert manifest["actor"]["email_sha256"] == actor["email_sha256"]
    assert manifest["use"]["trace_id"] == "trace-1"
    assert manifest["use"]["sequence"] == 7
    assert manifest["sender"]["verified"] is True
    assert manifest["sender"]["public_key"] == public.hex()
    assert manifest["reasoning"][0]["text"] == "Consider the claim policy."
    assert manifest["reasoning"][0]["reasoning_tokens"] == 12
    assert "ana@example.test" not in canonical_capture(manifest).decode()


def test_required_sender_signature_fails_closed(tmp_path) -> None:
    with pytest.raises(CaptureSignatureError):
        extract_capture_manifest(
            json.dumps(_request()).encode(),
            store=CaptureStore(tmp_path),
            context={"headers": {}, "require_sender_signature": True},
        )
