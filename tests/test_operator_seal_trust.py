# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Trust-pinning and fail-closed HSM behavior for operator attestations."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

from aegis.core.operator_seal import OperatorSealError, OperatorSealGate


def _make_ecdsa_hsm() -> MagicMock:
    private = ec.generate_private_key(ec.SECP256R1())
    public_hex = (
        private.public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        .hex()
    )

    def sign(data: bytes) -> tuple[bytes, str, str]:
        der_signature = private.sign(data, ec.ECDSA(hashes.SHA256()))
        r, s = asym_utils.decode_dss_signature(der_signature)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big"), public_hex, "pkcs11-ecdsa-sha256"

    backend = MagicMock()
    backend._available = True
    backend.sign.side_effect = sign
    return backend


def test_hsm_attestation_is_rejected_without_a_trusted_public_key_pin() -> None:
    signer = OperatorSealGate(
        signing_key="k",
        hsm_backend=_make_ecdsa_hsm(),
        trusted_public_keys=frozenset(),
    )
    with pytest.raises(OperatorSealError, match="trusted public key"):
        signer.create_attestation("operator", "package")


def test_hsm_verification_requires_the_pinned_key_not_the_attestation_key() -> None:
    backend = _make_ecdsa_hsm()
    _, public_hex, _ = backend.sign(b"pin probe")
    signer = OperatorSealGate(
        signing_key="k",
        hsm_backend=backend,
        trusted_public_keys=frozenset({public_hex}),
    )
    attestation = signer.create_attestation("operator", "package")

    trusted_verifier = OperatorSealGate(
        signing_key="",
        trusted_public_keys=frozenset({public_hex}),
    )
    assert trusted_verifier.verify_attestation(attestation).valid is True

    unpinned_verifier = OperatorSealGate(signing_key="", trusted_public_keys=frozenset())
    assert unpinned_verifier.verify_attestation(attestation).valid is False


def test_configured_hsm_failure_never_downgrades_to_hmac() -> None:
    backend = MagicMock()
    backend._available = True
    backend.sign.side_effect = RuntimeError("token unavailable")
    gate = OperatorSealGate(
        signing_key="k", hsm_backend=backend, trusted_public_keys=frozenset({"00"})
    )

    with pytest.raises(OperatorSealError, match="HSM sign failed") as raised:
        gate.create_attestation("operator", "package")

    assert "falling back" not in str(raised.value)
    backend.sign.assert_called_once()


def test_unavailable_configured_hsm_never_downgrades_to_hmac() -> None:
    backend = MagicMock()
    backend._available = False
    gate = OperatorSealGate(
        signing_key="k", hsm_backend=backend, trusted_public_keys=frozenset({"00"})
    )

    with pytest.raises(OperatorSealError, match="HSM is configured but unavailable"):
        gate.create_attestation("operator", "package")
