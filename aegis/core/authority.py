"""Optional pre-execution authority tokens with explicit replay boundaries.

Offline verification is stateless: it proves signature, exact request/policy/
scope binding and time validity. It cannot prove that a nonce was never used.
``AuthorityGuard`` adds a SQLite atomic consume before any provider execution.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

FORMAT = "aegis-authority/v1"
RECEIPT_FORMAT = "aegis-authority-receipt/v1"
ALGORITHM = "Ed25519"
_PAYLOAD_FIELDS = {
    "format",
    "algorithm",
    "issuer",
    "token_id",
    "request_hash",
    "policy_hash",
    "scope",
    "nonce",
    "issued_at",
    "expires_at",
}


class AuthorityError(ValueError):
    """A token is malformed, unauthenticated, out of scope or outside its time window."""


class AuthorityReplayError(AuthorityError):
    """The token's nonce was already consumed."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_hex(value: object, size: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == size * 2
        and all(character in "0123456789abcdef" for character in value)
    )


def authority_policy(
    endpoint: str, tenant_id: str, model: str, waf_strict_mode: bool
) -> dict[str, Any]:
    """Canonical effective policy inputs shared by issuer and gateway."""
    return {
        "endpoint": endpoint,
        "tenant_id": tenant_id,
        "model": model,
        "waf_strict_mode": bool(waf_strict_mode),
    }


def issue_authority_token(
    private_key: Ed25519PrivateKey,
    *,
    request_bytes: bytes,
    policy: dict[str, Any],
    scope: str,
    issuer: str,
    issued_at: int,
    expires_at: int,
    nonce: str | None = None,
    token_id: str | None = None,
) -> dict[str, Any]:
    """Issue a detached Ed25519 token over the exact request and policy hashes."""
    payload = {
        "format": FORMAT,
        "algorithm": ALGORITHM,
        "issuer": issuer,
        "token_id": token_id or secrets.token_hex(16),
        "request_hash": _sha256(request_bytes),
        "policy_hash": _sha256(_canonical(policy)),
        "scope": scope,
        "nonce": nonce or secrets.token_hex(16),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    _validate_payload(payload, max_ttl_seconds=300)
    return {
        "payload": payload,
        "signature": base64.urlsafe_b64encode(private_key.sign(_canonical(payload)))
        .decode("ascii")
        .rstrip("="),
    }


@dataclass(frozen=True)
class AuthorityReceipt:
    """Non-bearer evidence safe to commit; the signature itself is omitted."""

    issuer: str
    token_id: str
    request_hash: str
    policy_hash: str
    scope: str
    nonce: str
    issued_at: int
    expires_at: int

    def evidence(self) -> dict[str, Any]:
        return {
            "format": RECEIPT_FORMAT,
            "issuer": self.issuer,
            "token_id": self.token_id,
            "request_hash": self.request_hash,
            "policy_hash": self.policy_hash,
            "scope": self.scope,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


def _validate_payload(payload: dict[str, Any], *, max_ttl_seconds: int) -> None:
    if set(payload) != _PAYLOAD_FIELDS:
        raise AuthorityError("authority payload fields do not match the schema")
    if payload["format"] != FORMAT or payload["algorithm"] != ALGORITHM:
        raise AuthorityError("unsupported authority format or algorithm")
    for name in ("issuer", "scope"):
        if not isinstance(payload[name], str) or not 1 <= len(payload[name]) <= 256:
            raise AuthorityError(f"{name} must be a non-empty bounded string")
    for name, size in (("token_id", 16), ("request_hash", 32), ("policy_hash", 32), ("nonce", 16)):
        if not _valid_hex(payload[name], size):
            raise AuthorityError(f"{name} must be lowercase hex of the required size")
    for name in ("issued_at", "expires_at"):
        if not isinstance(payload[name], int) or isinstance(payload[name], bool):
            raise AuthorityError(f"{name} must be an integer")
    lifetime = payload["expires_at"] - payload["issued_at"]
    if lifetime <= 0 or lifetime > max_ttl_seconds:
        raise AuthorityError(f"authority lifetime must be 1..{max_ttl_seconds} seconds")


def _decode_signature(value: object) -> bytes:
    if not isinstance(value, str) or len(value) != 86:
        raise AuthorityError("authority signature must be unpadded base64url Ed25519")
    try:
        signature = base64.urlsafe_b64decode(value + "==")
    except (ValueError, TypeError) as exc:
        raise AuthorityError("authority signature is not valid base64url") from exc
    if (
        len(signature) != 64
        or base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != value
    ):
        raise AuthorityError("authority signature is not canonical Ed25519 bytes")
    return signature


def verify_authority_token(
    document: dict[str, Any],
    *,
    public_key: bytes,
    request_bytes: bytes,
    policy: dict[str, Any],
    scope: str,
    now: float,
    max_ttl_seconds: int = 300,
) -> AuthorityReceipt:
    """Verify a token statelessly; this alone does not prevent replay."""
    if not isinstance(document, dict) or set(document) != {"payload", "signature"}:
        raise AuthorityError("authority document must contain payload and signature")
    payload = document["payload"]
    if not isinstance(payload, dict):
        raise AuthorityError("authority payload must be an object")
    _validate_payload(payload, max_ttl_seconds=max_ttl_seconds)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            _decode_signature(document["signature"]), _canonical(payload)
        )
    except (InvalidSignature, ValueError) as exc:
        raise AuthorityError("authority signature does not verify") from exc
    expected = {
        "request_hash": _sha256(request_bytes),
        "policy_hash": _sha256(_canonical(policy)),
        "scope": scope,
    }
    for name, value in expected.items():
        if not secrets.compare_digest(payload[name], value):
            raise AuthorityError(f"authority {name} does not match execution")
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise AuthorityError("verification time must be finite")
    if now < payload["issued_at"]:
        raise AuthorityError("authority token is not yet valid")
    if now >= payload["expires_at"]:
        raise AuthorityError("authority token has expired")
    return AuthorityReceipt(
        issuer=payload["issuer"],
        token_id=payload["token_id"],
        request_hash=payload["request_hash"],
        policy_hash=payload["policy_hash"],
        scope=payload["scope"],
        nonce=payload["nonce"],
        issued_at=payload["issued_at"],
        expires_at=payload["expires_at"],
    )


class SQLiteAuthorityNonceStore:
    """Atomic nonce consumption shared across threads and process instances."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(path, timeout=5.0, check_same_thread=False)
        self._lock = threading.Lock()
        with self._connection:
            # WAL setup takes an exclusive lock and races when several verifier
            # processes start together. The default rollback journal plus FULL
            # sync preserves the one-insert atomicity this store actually needs.
            self._connection.execute("PRAGMA busy_timeout=5000")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS authority_nonces ("
                "nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )

    def consume(self, receipt: AuthorityReceipt, *, now: float | None = None) -> bool:
        """Insert once; an existing live or expired nonce is never reusable."""
        del now  # nonce uniqueness is permanent; expiry never authorises reuse
        with self._lock, self._connection:
            try:
                self._connection.execute(
                    "INSERT INTO authority_nonces(nonce, expires_at) VALUES (?, ?)",
                    (receipt.nonce, receipt.expires_at),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteAuthorityNonceStore:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class AuthorityGuard:
    """Verify and atomically consume a token before executing a governed request."""

    def __init__(self, *, public_key: bytes, nonce_path: Path, max_ttl_seconds: int = 300) -> None:
        if len(public_key) != 32:
            raise ValueError("authority public key must be 32 raw Ed25519 bytes")
        self._public_key = public_key
        self._store = SQLiteAuthorityNonceStore(nonce_path)
        self._max_ttl = max_ttl_seconds

    def authorize(
        self,
        *,
        token: str,
        request_bytes: bytes,
        policy: dict[str, Any],
        scope: str,
        now: float,
    ) -> AuthorityReceipt:
        try:
            document = json.loads(token)
        except (ValueError, TypeError) as exc:
            raise AuthorityError("authority token is not valid JSON") from exc
        receipt = verify_authority_token(
            document,
            public_key=self._public_key,
            request_bytes=request_bytes,
            policy=policy,
            scope=scope,
            now=now,
            max_ttl_seconds=self._max_ttl,
        )
        if not self._store.consume(receipt):
            raise AuthorityReplayError("authority token nonce was already consumed")
        return receipt

    def close(self) -> None:
        self._store.close()
