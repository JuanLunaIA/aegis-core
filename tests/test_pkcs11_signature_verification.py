# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""UC-054: pkcs11-rsa-pss-sha256 and pkcs11-ecdsa-sha256 verify in the ledger.

The PKCS#11 tiers were the last schemes the ledger could not check: a node
labelled ``pkcs11-*`` with well-shaped material read ``unverified`` and kept
its hardware-attested assurance. These tests sign real bound payloads with
real RSA-PSS and ECDSA keys through a stand-in token, then reopen the WAL and
pin the exported SPKI key to prove verification, pinning, and tamper detection.
"""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

from aegis.core.crypto_audit import CryptographicAuditLedger, SignatureAssurance

RSA_SCHEME = "pkcs11-rsa-pss-sha256"
ECDSA_SCHEME = "pkcs11-ecdsa-sha256"


def _spki_hex(key) -> str:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ).hex()


_RSA_PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_EC_PRIVATE = ec.generate_private_key(ec.SECP256R1())


class _RealToken:
    """Minimal HSM stand-in producing real PKCS#11-format signatures."""

    available = True

    def __init__(self, scheme: str) -> None:
        self.scheme = scheme
        self._private = _RSA_PRIVATE if scheme == RSA_SCHEME else _EC_PRIVATE
        self.public_key_hex = _spki_hex(self._private.public_key())

    def scheme_label(self) -> str:
        return self.scheme

    def sign(self, data: bytes):
        if self.scheme == RSA_SCHEME:
            signature = self._private.sign(
                data,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        else:
            der = self._private.sign(data, ec.ECDSA(hashes.SHA256()))
            r, s = asym_utils.decode_dss_signature(der)
            signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return signature, self.public_key_hex, self.scheme


def _write_chain(wal, scheme: str) -> str:
    token = _RealToken(scheme)
    ledger = CryptographicAuditLedger(persistence_path=str(wal), hsm_backend=token)
    try:
        ledger.commit_forensic(
            state_id="s0", request_bytes=b"req", response_bytes=b"resp", tenant_id="tenant-a"
        )
    finally:
        ledger.close()
    return token.public_key_hex


def _rewrite(wal, **fields: str) -> None:
    lines = [line for line in open(wal, encoding="utf-8").read().split("\n") if line.strip()]
    out: list[str] = []
    for line in lines:
        record = json.loads(line)
        record.update(fields)
        out.append(json.dumps(record, separators=(",", ":")))
    with open(wal, "w", encoding="utf-8") as handle:
        handle.write("\n".join(out) + "\n")


@pytest.mark.parametrize("scheme", [RSA_SCHEME, ECDSA_SCHEME])
def test_pinned_pkcs11_chain_verifies_as_hardware_attested(tmp_path, scheme):
    wal = tmp_path / "audit.jsonl"
    public_key = _write_chain(wal, scheme)

    ledger = CryptographicAuditLedger(persistence_path=str(wal), trusted_public_keys=[public_key])
    try:
        node = ledger.chain[0]
        assert node.signature_scheme == scheme
        assert ledger.signature_status(node) == "valid"
        assert ledger.verify_integrity() == (True, None)
        assert ledger.signature_assurance == SignatureAssurance.ASYMMETRIC_HARDWARE_ATTESTED
    finally:
        ledger.close()


@pytest.mark.parametrize("scheme", [RSA_SCHEME, ECDSA_SCHEME])
def test_unpinned_pkcs11_chain_is_unverified_not_attributed(tmp_path, scheme):
    wal = tmp_path / "audit.jsonl"
    _write_chain(wal, scheme)

    ledger = CryptographicAuditLedger(persistence_path=str(wal))
    try:
        node = ledger.chain[0]
        assert ledger.signature_status(node) == "unverified"
        assert ledger.verify_integrity() == (True, None)
        assert ledger.signature_assurance == SignatureAssurance.UNSIGNED
    finally:
        ledger.close()


@pytest.mark.parametrize("scheme", [RSA_SCHEME, ECDSA_SCHEME])
def test_tampered_pkcs11_signature_is_invalid(tmp_path, scheme):
    wal = tmp_path / "audit.jsonl"
    public_key = _write_chain(wal, scheme)
    record = json.loads(open(wal, encoding="utf-8").readline())
    signature = bytearray.fromhex(record["signature"])
    signature[0] ^= 0xFF
    _rewrite(wal, signature=bytes(signature).hex())

    ledger = CryptographicAuditLedger(persistence_path=str(wal), trusted_public_keys=[public_key])
    try:
        assert ledger.signature_status(ledger.chain[0]) == "invalid"
        assert ledger.verify_integrity() == (False, 0)
    finally:
        ledger.close()


def test_pkcs11_chain_under_a_foreign_pinned_key_is_invalid(tmp_path):
    wal = tmp_path / "audit.jsonl"
    _write_chain(wal, RSA_SCHEME)
    foreign = _spki_hex(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())

    ledger = CryptographicAuditLedger(persistence_path=str(wal), trusted_public_keys=[foreign])
    try:
        assert ledger.signature_status(ledger.chain[0]) == "invalid"
        assert ledger.verify_integrity() == (False, 0)
    finally:
        ledger.close()


def test_rsa_material_relabelled_as_ecdsa_is_invalid(tmp_path):
    wal = tmp_path / "audit.jsonl"
    public_key = _write_chain(wal, RSA_SCHEME)
    _rewrite(wal, signature_scheme=ECDSA_SCHEME)

    ledger = CryptographicAuditLedger(persistence_path=str(wal), trusted_public_keys=[public_key])
    try:
        assert ledger.signature_status(ledger.chain[0]) == "invalid"
        assert ledger.verify_integrity() == (False, 0)
    finally:
        ledger.close()
