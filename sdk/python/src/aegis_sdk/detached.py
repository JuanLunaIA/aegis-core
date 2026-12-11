# Copyright (c) 2026 Juan Luna.
# SPDX-License-Identifier: Apache-2.0
"""Detached Ed25519 and ML-DSA-65 verification with explicit backend status."""

from __future__ import annotations

from aegis_sdk.bundle import BundleInputError, _ed25519_verify, load_ed25519_public_key

ED25519 = "ed25519"
ML_DSA_65 = "ml-dsa-65"
ALGORITHMS = (ED25519, ML_DSA_65)
_ML_DSA_PUBLIC_BYTES = 1952
_ML_DSA_SIGNATURE_BYTES = 3309


class DetachedInputError(ValueError):
    """A detached-signature input is malformed or unsupported."""


def load_detached_public_key(data: bytes, algorithm: str) -> bytes:
    """Load an out-of-band key without accepting a key from the signature."""
    if algorithm == ED25519:
        try:
            return load_ed25519_public_key(data)
        except BundleInputError as exc:
            raise DetachedInputError(str(exc)) from exc
    if algorithm != ML_DSA_65:
        raise DetachedInputError(f"unsupported algorithm: {algorithm!r}")
    text = data.strip()
    if len(text) == _ML_DSA_PUBLIC_BYTES * 2:
        try:
            data = bytes.fromhex(text.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise DetachedInputError("ML-DSA-65 public key hex is invalid") from exc
    if len(data) != _ML_DSA_PUBLIC_BYTES:
        raise DetachedInputError(
            "ML-DSA-65 public key must be 1952 raw bytes or 3904 hex characters"
        )
    return data


def verify_detached(
    message: bytes, signature: bytes, public_key: bytes, algorithm: str
) -> bool | None:
    """Return True/False, or None when the required real backend is unavailable."""
    if algorithm == ED25519:
        if len(public_key) != 32 or len(signature) != 64:
            raise DetachedInputError("Ed25519 requires a 32-byte key and 64-byte signature")
        return _ed25519_verify(public_key, signature, message)
    if algorithm != ML_DSA_65:
        raise DetachedInputError(f"unsupported algorithm: {algorithm!r}")
    if len(public_key) != _ML_DSA_PUBLIC_BYTES:
        raise DetachedInputError("ML-DSA-65 public key must be 1952 bytes")
    if len(signature) != _ML_DSA_SIGNATURE_BYTES:
        raise DetachedInputError("ML-DSA-65 signature must be a 3309-byte value")
    try:
        import aegis_rust  # type: ignore[import-untyped]
    except ImportError:
        return None
    try:
        return bool(aegis_rust.verify_pqc_signature(message, signature, public_key))
    except Exception:
        # The backend is present and the lengths were already validated. A
        # decoding/verification exception is a rejected signature, not a reason
        # to report the evidence as unmeasured.
        return False
