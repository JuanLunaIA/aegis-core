# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Shared asymmetric report signing: ML-DSA-65, Ed25519 and RFC 3161 binding.

Report artifacts (ISO/IEC 27037 packages, forensic PDF reports, archival
bundles, custody transfers) can carry a detached signature attachment produced
by :func:`sign_report`:

* ``ed25519`` — 64-byte Ed25519 signature over the exact payload bytes;
* ``ml-dsa-65`` — real ML-DSA-65 signature through :class:`PQCSigner`;
* ``rfc3161`` — optional token declaration whose ``subject_sha256`` must equal
  the SHA-256 of the signed payload (the token itself is verified externally
  with ``openssl ts -verify`` against the TSA trust store).

:func:`verify_report_signatures` fails closed: every present signature must
verify against a pinned public key supplied by the verifier, and the payload
digest must match. A signature checked against a key carried in the same
attachment is not attribution.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegis.core.pqc_signer import PQCSigner

SCHEME_ED25519 = "ed25519"
SCHEME_ML_DSA_65 = "ml-dsa-65"


class ReportSigningError(ValueError):
    """The report signature attachment could not be produced."""


def sign_report(
    data: bytes,
    *,
    ed25519_private_key: bytes | None = None,
    pqc_signer: Any | None = None,
    rfc3161_token: bytes | None = None,
    rfc3161_subject_sha256: str | None = None,
    rfc3161_tsa_url: str = "",
) -> dict[str, Any]:
    """Sign *data* with the supplied signers and optional RFC 3161 token."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("report signing payload must be bytes")
    payload = bytes(data)
    digest = hashlib.sha256(payload).hexdigest()
    signatures: list[dict[str, str]] = []
    if ed25519_private_key is not None:
        if len(ed25519_private_key) != 32:
            raise ReportSigningError(
                f"Ed25519 private key must be 32 bytes, got {len(ed25519_private_key)}"
            )
        signer = Ed25519PrivateKey.from_private_bytes(ed25519_private_key)
        public_raw = signer.public_key().public_bytes_raw()
        signatures.append(
            {
                "scheme": SCHEME_ED25519,
                "signature": signer.sign(payload).hex(),
                "public_key": public_raw.hex(),
                "public_key_sha256": hashlib.sha256(public_raw).hexdigest(),
            }
        )
    if pqc_signer is not None:
        signature = bytes(pqc_signer.sign(payload))
        public_bytes = bytes(pqc_signer.public_key)
        signatures.append(
            {
                "scheme": SCHEME_ML_DSA_65,
                "signature": signature.hex(),
                "public_key": public_bytes.hex(),
                "public_key_sha256": hashlib.sha256(public_bytes).hexdigest(),
            }
        )
    rfc_entry: dict[str, Any] | None = None
    if rfc3161_token is not None:
        if rfc3161_subject_sha256 != digest:
            raise ReportSigningError(
                "rfc3161_subject_sha256 must equal the SHA-256 of the signed payload"
            )
        rfc_entry = {
            "token_b64": base64.b64encode(bytes(rfc3161_token)).decode("ascii"),
            "subject_sha256": digest,
            "tsa_url": rfc3161_tsa_url,
        }
    if not signatures and rfc_entry is None:
        raise ReportSigningError("no signer or RFC 3161 token supplied")
    return {"payload_sha256": digest, "signatures": signatures, "rfc3161": rfc_entry}


def _verify_entry(
    entry: Mapping[str, Any],
    payload: bytes,
    *,
    trusted_ed25519_hex: str | None,
    trusted_pqc_hex: str | None,
) -> bool:
    scheme = entry.get("scheme")
    signature_hex = entry.get("signature")
    public_hex = entry.get("public_key")
    if not all(isinstance(value, str) for value in (signature_hex, public_hex)):
        return False
    try:
        signature = bytes.fromhex(signature_hex)  # type: ignore[arg-type]
        public_bytes = bytes.fromhex(public_hex)  # type: ignore[arg-type]
    except ValueError:
        return False
    if scheme == SCHEME_ED25519:
        if not isinstance(trusted_ed25519_hex, str):
            return False
        try:
            if public_bytes != bytes.fromhex(trusted_ed25519_hex):
                return False
            Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, payload)
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True
    if scheme == SCHEME_ML_DSA_65:
        if not isinstance(trusted_pqc_hex, str):
            return False
        try:
            if public_bytes != bytes.fromhex(trusted_pqc_hex):
                return False
        except ValueError:
            return False
        return bool(PQCSigner.verify(payload, signature, public_bytes))
    return False


def verify_report_signatures(
    data: bytes,
    attachment: Mapping[str, Any],
    *,
    trusted_ed25519_hex: str | None = None,
    trusted_pqc_hex: str | None = None,
) -> bool:
    """Verifies every signature against a pinned key; fails closed on any gap."""
    if not isinstance(data, (bytes, bytearray)) or not isinstance(attachment, Mapping):
        return False
    payload = bytes(data)
    digest = hashlib.sha256(payload).hexdigest()
    if attachment.get("payload_sha256") != digest:
        return False
    entries = attachment.get("signatures")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        return False
    for entry in entries:
        if not isinstance(entry, Mapping):
            return False
        if not _verify_entry(
            entry,
            payload,
            trusted_ed25519_hex=trusted_ed25519_hex,
            trusted_pqc_hex=trusted_pqc_hex,
        ):
            return False
    rfc = attachment.get("rfc3161")
    if rfc is None:
        return bool(entries)
    if not isinstance(rfc, Mapping) or rfc.get("subject_sha256") != digest:
        return False
    token_b64 = rfc.get("token_b64")
    if not isinstance(token_b64, str):
        return False
    try:
        token = base64.b64decode(token_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    return bool(token)


__all__ = [
    "ReportSigningError",
    "SCHEME_ED25519",
    "SCHEME_ML_DSA_65",
    "sign_report",
    "verify_report_signatures",
]
