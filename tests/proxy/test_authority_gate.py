"""HTTP pre-execution authority gate and signed evidence receipt."""

from __future__ import annotations

import json
import time
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.config import AegisSettings
from aegis.core.authority import AuthorityGuard, authority_policy, issue_authority_token
from aegis.proxy.app import create_app


@pytest.mark.asyncio
async def test_chat_requires_consumes_and_rejects_replayed_authority(tmp_path) -> None:
    private = Ed25519PrivateKey.generate()
    raw_body = json.dumps(
        {"model": "model-a", "messages": [{"role": "user", "content": "bounded"}]},
        separators=(",", ":"),
    ).encode()
    settings = AegisSettings(
        backend_api_key="backend-test",
        api_keys="proxy-test",
        wal_path=tmp_path / "authority.wal",
        waf_strict_mode=False,
    )
    app = create_app(settings)
    guard = AuthorityGuard(
        public_key=private.public_key().public_bytes_raw(),
        nonce_path=tmp_path / "authority-nonces.db",
    )
    app.state.aegis.authority_guard = guard
    forwarder = AsyncMock()
    payload = {
        "model": "model-a",
        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
    }
    upstream = MagicMock()
    upstream.status_code = 200
    upstream.content = json.dumps(payload).encode()
    upstream.json.return_value = payload
    upstream.headers = {}
    forwarder.forward_json.return_value = upstream
    app.state.aegis.forwarder = forwarder

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            headers = {"authorization": "Bearer proxy-test", "content-type": "application/json"}
            missing = await client.post("/v1/chat/completions", content=raw_body, headers=headers)
            assert missing.status_code == 403
            forwarder.forward_json.assert_not_called()

            now = int(time.time())
            token = issue_authority_token(
                private,
                request_bytes=raw_body,
                policy=authority_policy("/v1/chat/completions", "development", "model-a", False),
                scope="/v1/chat/completions",
                issuer="test-control-plane",
                issued_at=now - 2,
                expires_at=now + 30,
            )
            authorized_headers = {**headers, "x-aegis-authority": json.dumps(token)}
            accepted = await client.post(
                "/v1/chat/completions", content=raw_body, headers=authorized_headers
            )
            assert accepted.status_code == 200, accepted.text
            assert forwarder.forward_json.call_count == 1

            replayed = await client.post(
                "/v1/chat/completions", content=raw_body, headers=authorized_headers
            )
            assert replayed.status_code == 403
            assert forwarder.forward_json.call_count == 1

        receipt = app.state.aegis.ledger.chain[-1].capture["authority"]
        assert receipt["token_id"] == token["payload"]["token_id"]
        assert receipt["request_hash"] == token["payload"]["request_hash"]
        assert "signature" not in receipt
        assert "x-aegis-authority" not in app.state.aegis.ledger.chain[-1].capture.get(
            "context", {}
        )
    finally:
        guard.close()
        await app.state.aegis.ratelimiter.close()
        app.state.aegis.ledger.close()
