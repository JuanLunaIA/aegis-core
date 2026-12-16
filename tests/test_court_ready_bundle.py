# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Court-ready evidentiary bundle (FRE 902(14) / ISO/IEC 27037 inputs).

The bundle carries the original records with SHA-256/SHA-512 digests, validated
MMR v2 inclusion proofs, node signature descriptors, an optional RFC 3161 token
declaration, a pre-filled technical certificate, business-records metadata, an
optional Ed25519 manifest signature, and a standalone ``verify.py``.
No claim of legal admissibility is made; that is a court's determination.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.core.court_ready_bundle import (
    CourtReadyBundleError,
    build_court_ready_bundle,
    verify_court_ready_bundle,
)
from aegis.core.crypto_audit import CryptographicAuditLedger

SEED = bytes(range(32))


def _public_hex() -> str:
    key = Ed25519PrivateKey.from_private_bytes(SEED).public_key()
    return key.public_bytes_raw().hex()


def _nodes(tmp_path: Path, count: int = 2) -> list:
    run_dir = tmp_path / f"ledger-{uuid.uuid4().hex}"
    run_dir.mkdir()
    ledger = CryptographicAuditLedger(
        persistence_path=str(run_dir / "audit.jsonl"),
        signing_key="court-ready-test-key",
    )
    nodes = []
    try:
        for index in range(count):
            nodes.append(
                ledger.commit_forensic(
                    state_id=f"req-{index}",
                    request_bytes=json.dumps({"prompt": f"q{index}"}).encode(),
                    response_bytes=json.dumps({"answer": f"a{index}"}).encode(),
                    tenant_id="tenant-a",
                    model="model-v1",
                    endpoint="chat.completions",
                    signer_name="Dr. Reviewer",
                    signature_meaning="approved",
                )
            )
    finally:
        ledger.close()
    return nodes


def _options(**overrides: object) -> dict[str, object]:
    options: dict[str, object] = {
        "operator": "Alice Smith <alice@example.org>",
        "acquisition_reason": "litigation hold 2026-001",
        "time_synchronization_method": "NTS (authenticated NTP)",
        "manifest_signing_key": SEED,
        "generated_at": datetime(2026, 12, 16, tzinfo=UTC),
    }
    options.update(overrides)
    return options


def _build(tmp_path: Path, nodes: list | None = None, **kwargs: object) -> bytes:
    return build_court_ready_bundle(
        nodes if nodes is not None else _nodes(tmp_path),
        **_options(**kwargs),  # type: ignore[arg-type]
    )


def _entries(bundle: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _rewrite(bundle: bytes, **changes: bytes) -> bytes:
    archive = _entries(bundle)
    archive.update(changes)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as out:
        for name, payload in archive.items():
            out.writestr(name, payload)
    return buffer.getvalue()


def test_bundle_contains_required_court_ready_artifacts(tmp_path: Path) -> None:
    bundle = _build(tmp_path)
    entries = _entries(bundle)
    names = set(entries)
    assert "manifest.json" in names
    assert "manifest.json.sig" in names
    assert "mmr_proofs.json" in names
    assert "signatures.json" in names
    assert "technical_certificate.json" in names
    assert "technical_certificate.md" in names
    assert "business_context.json" in names
    assert "verify.py" in names
    record_names = sorted(name for name in names if name.startswith("records/"))
    assert record_names == ["records/0000.json", "records/0001.json"]

    manifest = json.loads(entries["manifest.json"])
    assert manifest["bundle_version"] == "aegis-court-ready-bundle-v1"
    for entry in manifest["files"]:
        payload = entries[entry["name"]]
        assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
        assert entry["sha512"] == hashlib.sha512(payload).hexdigest()
    for entry in manifest["records"]:
        payload = entries[entry["file"]]
        assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
        assert entry["sha512"] == hashlib.sha512(payload).hexdigest()

    proofs = json.loads(entries["mmr_proofs.json"])
    assert proofs["version"] == "aegis-mmr-inclusion-v2"
    assert all(item["proof"]["version"] == "aegis-mmr-inclusion-v2" for item in proofs["proofs"])

    certificate = json.loads(entries["technical_certificate.json"])
    assert "SHA-256" in certificate["algorithms"]["record_hashes"]
    assert "SHA-512" in certificate["algorithms"]["record_hashes"]
    assert certificate["time_synchronization_method"] == "NTS (authenticated NTP)"
    assert "aegis-sdk verify" in certificate["offline_verification"]
    assert certificate["signature_block_ready_for_completion"] is True
    assert certificate["signature_block"]["administrator_signature"] == ""

    business = json.loads(entries["business_context.json"])
    assert "model-v1" in business["models"]
    assert business["time_synchronization_method"] == "NTS (authenticated NTP)"

    result = verify_court_ready_bundle(bundle, trusted_public_key_hex=_public_hex())
    assert result.valid is True
    assert result.proofs_checked == 2


def test_bundle_verifies_without_signature_when_no_key_is_pinned(tmp_path: Path) -> None:
    bundle = _build(tmp_path, manifest_signing_key=None)
    result = verify_court_ready_bundle(bundle)
    assert result.valid is True
    assert "manifest.json.sig" not in _entries(bundle)


def test_tampered_record_is_rejected(tmp_path: Path) -> None:
    bundle = _build(tmp_path)
    entry = _entries(bundle)
    tampered_record = entry["records/0000.json"].replace(b"model-v1", b"model-v2")
    assert tampered_record != entry["records/0000.json"]
    tampered = _rewrite(bundle, **{"records/0000.json": tampered_record})
    result = verify_court_ready_bundle(tampered, trusted_public_key_hex=_public_hex())
    assert result.valid is False
    assert any("0000.json" in error for error in result.errors)


def test_wrong_pinned_key_is_rejected(tmp_path: Path) -> None:
    bundle = _build(tmp_path)
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    result = verify_court_ready_bundle(bundle, trusted_public_key_hex=other)
    assert result.valid is False
    assert any("signature" in error.lower() for error in result.errors)


def test_rfc3161_token_is_declared_and_bound_to_records_digest(tmp_path: Path) -> None:
    token = b"dummy-rfc3161-token-for-wiring-test"
    nodes = _nodes(tmp_path)
    seed_bundle = _build(tmp_path, nodes=nodes)
    manifest = json.loads(_entries(seed_bundle)["manifest.json"])
    subject = manifest["records_sha256"]
    bundle = _build(
        tmp_path,
        nodes=nodes,
        rfc3161_token=token,
        rfc3161_subject_sha256=subject,
        rfc3161_tsa_url="https://tsa.example.test",
    )
    entries = _entries(bundle)
    assert entries["rfc3161/token.tsr"] == token
    certificate = json.loads(entries["technical_certificate.json"])
    assert certificate["rfc3161"]["included"] is True
    assert certificate["rfc3161"]["subject_sha256"] == subject
    result = verify_court_ready_bundle(bundle, trusted_public_key_hex=_public_hex())
    assert result.valid is True


def test_rfc3161_token_requires_matching_subject(tmp_path: Path) -> None:
    with pytest.raises(CourtReadyBundleError, match="rfc3161_subject_sha256"):
        _build(tmp_path, rfc3161_token=b"token")


def test_bundle_requires_valid_mmr_v2_proof(tmp_path: Path) -> None:
    node = _nodes(tmp_path, count=1)[0]
    node.mmr_proof = None
    with pytest.raises(CourtReadyBundleError, match="MMR"):
        build_court_ready_bundle(
            [node],
            operator="op",
            acquisition_reason="test",
            time_synchronization_method="NTP",
        )


def test_embedded_verify_script_runs_offline(tmp_path: Path) -> None:
    bundle = _build(tmp_path)
    target = tmp_path / "bundle"
    target.mkdir()
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        archive.extractall(target)
    env = dict(os.environ, AEGIS_PUBLIC_KEY_HEX=_public_hex())
    ok = subprocess.run(  # noqa: S603
        [sys.executable, str(target / "verify.py")],
        cwd=target,
        env=env,
        text=True,
        capture_output=True,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "PASS" in ok.stdout

    record = target / "records" / "0000.json"
    record.write_bytes(record.read_bytes().replace(b"model-v1", b"model-v2"))
    bad = subprocess.run(  # noqa: S603
        [sys.executable, str(target / "verify.py")],
        cwd=target,
        env=env,
        text=True,
        capture_output=True,
    )
    assert bad.returncode != 0
    assert "FAIL" in bad.stdout
