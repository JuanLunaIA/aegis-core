"""Signed pre-execution authority tokens and atomic replay consumption."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.core.authority import (
    AuthorityError,
    AuthorityReplayError,
    SQLiteAuthorityNonceStore,
    authority_policy,
    issue_authority_token,
    verify_authority_token,
)


def _keys():
    private = Ed25519PrivateKey.generate()
    return private, private.public_key().public_bytes_raw()


def _issued(private, **changes):
    now = changes.pop("now", 1_800_000_000)
    policy = authority_policy("/v1/chat/completions", "tenant-a", "model-a", True)
    return issue_authority_token(
        private,
        request_bytes=b'{"model":"model-a"}',
        policy=policy,
        scope="/v1/chat/completions",
        issuer="control-plane-test",
        issued_at=now - 5,
        expires_at=now + 55,
        **changes,
    )


def test_genuine_token_verifies_offline_and_binds_every_field() -> None:
    private, public = _keys()
    token = _issued(private)
    policy = authority_policy("/v1/chat/completions", "tenant-a", "model-a", True)
    receipt = verify_authority_token(
        token,
        public_key=public,
        request_bytes=b'{"model":"model-a"}',
        policy=policy,
        scope="/v1/chat/completions",
        now=1_800_000_000,
    )
    assert receipt.issuer == "control-plane-test"
    assert receipt.evidence()["format"] == "aegis-authority-receipt/v1"

    for key, value in (
        ("request_bytes", b'{"model":"model-b"}'),
        ("policy", authority_policy("/v1/chat/completions", "tenant-b", "model-a", True)),
        ("scope", "/v1/messages"),
        ("now", 1_800_000_061),
    ):
        arguments = {
            "public_key": public,
            "request_bytes": b'{"model":"model-a"}',
            "policy": policy,
            "scope": "/v1/chat/completions",
            "now": 1_800_000_000,
        }
        arguments[key] = value
        with pytest.raises(AuthorityError):
            verify_authority_token(token, **arguments)


def test_tampered_payload_signature_and_future_time_fail() -> None:
    private, public = _keys()
    token = _issued(private)
    token["payload"]["nonce"] = "f" * 32
    with pytest.raises(AuthorityError, match="signature"):
        verify_authority_token(
            token,
            public_key=public,
            request_bytes=b'{"model":"model-a"}',
            policy=authority_policy("/v1/chat/completions", "tenant-a", "model-a", True),
            scope="/v1/chat/completions",
            now=1_800_000_000,
        )
    with pytest.raises(AuthorityError, match="not yet valid|expired"):
        verify_authority_token(
            _issued(private),
            public_key=public,
            request_bytes=b'{"model":"model-a"}',
            policy=authority_policy("/v1/chat/completions", "tenant-a", "model-a", True),
            scope="/v1/chat/completions",
            now=1_799_999_990,
        )


def test_sqlite_nonce_store_allows_only_one_consumer_across_instances(tmp_path) -> None:
    private, public = _keys()
    token = _issued(private)
    policy = authority_policy("/v1/chat/completions", "tenant-a", "model-a", True)
    path = tmp_path / "nonces.db"

    def consume() -> bool:
        with SQLiteAuthorityNonceStore(path) as store:
            receipt = verify_authority_token(
                token,
                public_key=public,
                request_bytes=b'{"model":"model-a"}',
                policy=policy,
                scope="/v1/chat/completions",
                now=1_800_000_000,
            )
            return store.consume(receipt)

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: consume(), range(24)))
    assert results.count(True) == 1
    assert results.count(False) == 23


def test_guard_rejects_replay_and_closes_cleanly(tmp_path) -> None:
    from aegis.core.authority import AuthorityGuard

    private, public = _keys()
    token = _issued(private)
    guard = AuthorityGuard(public_key=public, nonce_path=tmp_path / "guard.db")
    arguments = {
        "token": json.dumps(token),
        "request_bytes": b'{"model":"model-a"}',
        "policy": authority_policy("/v1/chat/completions", "tenant-a", "model-a", True),
        "scope": "/v1/chat/completions",
        "now": 1_800_000_000,
    }
    guard.authorize(**arguments)
    with pytest.raises(AuthorityReplayError):
        guard.authorize(**arguments)
    guard.close()
