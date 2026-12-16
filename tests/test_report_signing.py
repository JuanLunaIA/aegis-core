# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Asymmetric + RFC 3161 report signing (ML-DSA-65, Ed25519, token binding)."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.core import report_signing
from aegis.core.crypto_audit import CryptographicAuditLedger
from aegis.core.forensic_pdf_report import (
    ForensicReportBuilder,
    ReportClassification,
    sign_report_artifact,
    verify_report_artifact_signatures,
)
from aegis.core.iso27037_evidence import (
    build_evidence_package,
    evidence_package_signing_payload,
    sign_evidence_package,
    verify_evidence_package_signatures,
    verify_seal,
)
from aegis.core.report_signing import (
    ReportSigningError,
    sign_report,
    verify_report_signatures,
)

SEED = bytes(range(32))
PQC_SEED = bytes(range(32, 64))


def _public_hex(seed: bytes = SEED) -> str:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex()


def _pqc_public_hex() -> str:
    return b"pqc-public-bytes".hex()


def _fake_pqc_signer():
    class _Signer:
        public_key = b"pqc-public-bytes"

        def sign(self, data: bytes) -> bytes:
            return hashlib.sha512(data).digest()

    return _Signer()


def _fake_pqc_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        report_signing.PQCSigner,
        "verify",
        staticmethod(
            lambda data, signature, public_key: signature == hashlib.sha512(data).digest()
        ),
    )


def test_sign_and_verify_ed25519_only() -> None:
    data = b"report payload"
    attachment = sign_report(data, ed25519_private_key=SEED)
    assert attachment["payload_sha256"] == hashlib.sha256(data).hexdigest()
    assert len(attachment["signatures"]) == 1
    assert attachment["signatures"][0]["scheme"] == "ed25519"
    assert verify_report_signatures(data, attachment, trusted_ed25519_hex=_public_hex()) is True
    wrong = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    assert verify_report_signatures(data, attachment, trusted_ed25519_hex=wrong) is False
    assert (
        verify_report_signatures(b"tampered", attachment, trusted_ed25519_hex=_public_hex())
        is False
    )
    assert verify_report_signatures(data, attachment) is False


def test_dual_mldsa_ed25519_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_pqc_verify(monkeypatch)
    data = b"dual signed report"
    attachment = sign_report(data, ed25519_private_key=SEED, pqc_signer=_fake_pqc_signer())
    schemes = {entry["scheme"] for entry in attachment["signatures"]}
    assert schemes == {"ed25519", "ml-dsa-65"}
    assert (
        verify_report_signatures(
            data,
            attachment,
            trusted_ed25519_hex=_public_hex(),
            trusted_pqc_hex=_pqc_public_hex(),
        )
        is True
    )
    assert verify_report_signatures(data, attachment, trusted_ed25519_hex=_public_hex()) is False
    attachment["signatures"][1]["public_key"] = "00" * 32
    assert (
        verify_report_signatures(
            data,
            attachment,
            trusted_ed25519_hex=_public_hex(),
            trusted_pqc_hex=_pqc_public_hex(),
        )
        is False
    )


def test_rfc3161_token_must_bind_payload_digest() -> None:
    data = b"timestamp me"
    subject = hashlib.sha256(data).hexdigest()
    attachment = sign_report(
        data,
        ed25519_private_key=SEED,
        rfc3161_token=b"token-bytes",
        rfc3161_subject_sha256=subject,
        rfc3161_tsa_url="https://tsa.example",
    )
    assert base64.b64decode(attachment["rfc3161"]["token_b64"]) == b"token-bytes"
    assert attachment["rfc3161"]["subject_sha256"] == subject
    assert verify_report_signatures(data, attachment, trusted_ed25519_hex=_public_hex()) is True
    with pytest.raises(ReportSigningError, match="rfc3161_subject_sha256"):
        sign_report(
            data,
            ed25519_private_key=SEED,
            rfc3161_token=b"token",
            rfc3161_subject_sha256="00" * 32,
        )


def test_signing_requires_at_least_one_key_or_token() -> None:
    with pytest.raises(ReportSigningError, match="no signer"):
        sign_report(b"data")


def _ledger(tmp_path: Path) -> CryptographicAuditLedger:
    return CryptographicAuditLedger(
        persistence_path=str(tmp_path / "audit.jsonl"), signing_key="report-signing-key"
    )


def test_iso27037_package_signing_preserves_seal_and_verifies(tmp_path: Path) -> None:
    with _ledger(tmp_path) as ledger:
        ledger.commit_forensic(
            state_id="s-1", request_bytes=b"req", response_bytes=b"resp", tenant_id="t-1"
        )
        pkg = build_evidence_package(ledger, operator="Examiner")
    unsigned = pkg.to_dict()
    assert "signatures" not in unsigned
    assert verify_seal(unsigned) is True

    payload = evidence_package_signing_payload(pkg)
    subject = hashlib.sha256(payload).hexdigest()
    signed = sign_evidence_package(
        pkg,
        ed25519_private_key=SEED,
        rfc3161_token=b"iso-token",
        rfc3161_subject_sha256=subject,
    )
    signed_dict = signed.to_dict()
    assert "signatures" in signed_dict
    assert verify_seal(signed_dict) is True
    assert (
        verify_evidence_package_signatures(signed_dict, trusted_ed25519_hex=_public_hex()) is True
    )
    tampered = json.loads(json.dumps(signed_dict))
    tampered["node_count"] = 999
    assert verify_seal(tampered) is False
    assert verify_evidence_package_signatures(tampered, trusted_ed25519_hex=_public_hex()) is False


def test_iso27037_builder_can_sign_inline(tmp_path: Path) -> None:
    with _ledger(tmp_path) as ledger:
        ledger.commit_forensic(state_id="s-2", request_bytes=b"req", tenant_id="t-1")
        pkg = build_evidence_package(ledger, operator="Examiner", ed25519_private_key=SEED)
    assert verify_seal(pkg.to_dict()) is True
    assert (
        verify_evidence_package_signatures(pkg.to_dict(), trusted_ed25519_hex=_public_hex()) is True
    )


def _report():
    builder = ForensicReportBuilder(
        operator_identity="Examiner",
        acquisition_reason="test",
        classification=ReportClassification.UNCLASSIFIED,
    )
    return builder.build_from_nodes(
        [
            {
                "state_id": "n-1",
                "timestamp": datetime(2026, 12, 16, tzinfo=UTC).timestamp(),
                "tenant_id": "t-1",
                "request_hash": "a" * 64,
                "response_hash": "b" * 64,
                "node_hash": "c" * 64,
                "signature_scheme": "hmac-sha256",
            }
        ],
        chain_root_hash="d" * 64,
        integrity_status="VERIFIED",
    )


def test_forensic_report_signing_preserves_seal_and_verifies() -> None:
    report = _report()
    assert "signatures" not in report.to_dict()
    assert report.compute_seal() == report.integrity_seal
    sign_report_artifact(report, ed25519_private_key=SEED)
    signed_dict = report.to_dict()
    assert "signatures" in signed_dict
    assert report.compute_seal() == report.integrity_seal
    assert verify_report_artifact_signatures(report, trusted_ed25519_hex=_public_hex()) is True
    tampered = json.loads(json.dumps(signed_dict))
    tampered["operator_identity"] = "Mallory"
    assert verify_report_artifact_signatures(tampered, trusted_ed25519_hex=_public_hex()) is False


def test_archival_bundle_ed25519_signature_and_verification() -> None:
    from aegis.core.archival_bundle import ArchivalBundleManager

    public_raw = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    manager = ArchivalBundleManager(
        signing_key="archival-hmac-key",
        ed25519_private_key=SEED,
        ed25519_public_key=public_raw,
    )
    bundle = manager.seal({"evidence": "abc"}, operator="alice")
    assert "asymmetric_signatures" in bundle.to_dict()
    assert manager.verify(bundle).valid is True

    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    wrong_manager = ArchivalBundleManager(
        signing_key="archival-hmac-key", ed25519_public_key=wrong_key
    )
    result = wrong_manager.verify(bundle)
    assert result.valid is False
    assert "asymmetric" in result.failed_algos

    plain = ArchivalBundleManager(signing_key="archival-hmac-key").seal({"x": 1})
    assert "asymmetric_signatures" not in plain.to_dict()


def test_archival_bundle_mldsa_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    from aegis.core.archival_bundle import ArchivalBundleManager

    _fake_pqc_verify(monkeypatch)
    manager = ArchivalBundleManager(
        signing_key="archival-hmac-key",
        pqc_signer=_fake_pqc_signer(),
        pqc_public_key=b"pqc-public-bytes",
    )
    bundle = manager.seal({"evidence": "pqc"})
    assert manager.verify(bundle).valid is True
    wrong = ArchivalBundleManager(signing_key="archival-hmac-key", pqc_public_key=b"other-key")
    assert wrong.verify(bundle).valid is False


def test_custody_transfer_ed25519_signatures(tmp_path: Path) -> None:
    from aegis.core.custody_transfer import CustodyTransferLog

    public_raw = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    path = tmp_path / "custody.jsonl"
    log = CustodyTransferLog(
        path,
        signing_key="custody-hmac-key",
        ed25519_private_key=SEED,
        ed25519_public_key=public_raw,
    )
    record = log.record(transferor="alice", transferee="bob", package_id="pkg-1")
    assert "asymmetric_signatures" in record.to_dict()
    ok, errors = log.verify()
    assert ok is True, errors

    wrong_public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    wrong_log = CustodyTransferLog(
        path, signing_key="custody-hmac-key", ed25519_public_key=wrong_public
    )
    ok2, errors2 = wrong_log.verify()
    assert ok2 is False
    assert any("asymmetric signature" in error for error in errors2)


def test_custody_transfer_unsigned_records_keep_legacy_shape(tmp_path: Path) -> None:
    from aegis.core.custody_transfer import CustodyTransferLog

    log = CustodyTransferLog(tmp_path / "custody.jsonl", signing_key="custody-hmac-key")
    record = log.record(transferor="a", transferee="b", package_id="p")
    assert "asymmetric_signatures" not in record.to_dict()
    ok, errors = log.verify()
    assert ok is True, errors


def test_rfc3161_token_only_attachment_verifies() -> None:
    data = b"timestamp only report"
    subject = hashlib.sha256(data).hexdigest()
    attachment = sign_report(
        data,
        rfc3161_token=b"tsa-token-bytes",
        rfc3161_subject_sha256=subject,
        rfc3161_tsa_url="https://tsa.example",
    )
    assert attachment["signatures"] == []
    assert attachment["rfc3161"]["subject_sha256"] == subject
    assert verify_report_signatures(data, attachment) is True
    assert verify_report_signatures(b"different", attachment) is False
    attachment["rfc3161"]["subject_sha256"] = "00" * 32
    assert verify_report_signatures(data, attachment) is False


def test_archival_bundle_rfc3161_token_attachment() -> None:
    from aegis.core.archival_bundle import ArchivalBundleManager

    public_raw = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    content: dict[str, object] = {"evidence": "timestamped"}
    raw = json.dumps(content, sort_keys=True, separators=(",", ":")).encode()
    subject = hashlib.sha256(raw).hexdigest()
    manager = ArchivalBundleManager(
        signing_key="archival-hmac-key",
        ed25519_private_key=SEED,
        ed25519_public_key=public_raw,
        rfc3161_token=b"archival-token",
        rfc3161_subject_sha256=subject,
        rfc3161_tsa_url="https://tsa.example",
    )
    bundle = manager.seal(content)
    attachment = bundle.to_dict()["asymmetric_signatures"]
    assert isinstance(attachment, dict)
    assert attachment["rfc3161"]["subject_sha256"] == subject
    assert manager.verify(bundle).valid is True

    wrong = ArchivalBundleManager(
        signing_key="archival-hmac-key",
        rfc3161_token=b"archival-token",
        rfc3161_subject_sha256="00" * 32,
    )
    with pytest.raises(ReportSigningError, match="rfc3161_subject_sha256"):
        wrong.seal(content)


def test_custody_transfer_rfc3161_token_binding(tmp_path: Path) -> None:
    from aegis.core.custody_transfer import CustodyTransferLog, CustodyTransferRecord

    timestamp = "2026-12-16T00:00:00+00:00"
    body = CustodyTransferRecord(
        index=0,
        timestamp_iso=timestamp,
        transferor="alice",
        transferee="bob",
        package_id="pkg-1",
        evidence_hash="",
        reason="",
        authorization="",
        extra={},
    )
    canonical = json.dumps(body._body_dict(), sort_keys=True, separators=(",", ":"))
    subject = hashlib.sha256(canonical.encode()).hexdigest()
    path = tmp_path / "custody.jsonl"
    log = CustodyTransferLog(path, signing_key="custody-hmac-key")
    record = log.record(
        transferor="alice",
        transferee="bob",
        package_id="pkg-1",
        timestamp_iso=timestamp,
        rfc3161_token=b"custody-token",
        rfc3161_subject_sha256=subject,
        rfc3161_tsa_url="https://tsa.example",
    )
    assert record.asymmetric_signatures["rfc3161"]["subject_sha256"] == subject
    ok, errors = log.verify()
    assert ok is True, errors

    bad = CustodyTransferLog(tmp_path / "bad.jsonl", signing_key="custody-hmac-key")
    with pytest.raises(ReportSigningError, match="rfc3161_subject_sha256"):
        bad.record(
            transferor="alice",
            transferee="bob",
            package_id="pkg-1",
            timestamp_iso=timestamp,
            rfc3161_token=b"custody-token",
            rfc3161_subject_sha256="00" * 32,
        )
