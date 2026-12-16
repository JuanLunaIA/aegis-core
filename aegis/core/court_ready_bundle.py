# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Court-ready evidentiary bundle assembly and verification.

Builds a self-contained ZIP intended to support a litigation or audit review:

* original records with SHA-256 and SHA-512 digests;
* validated MMR v2 inclusion proofs;
* node signature descriptors (scheme, signature, public key, assurance tier);
* an optional RFC 3161 token declaration bound to the records digest;
* a pre-filled technical certificate ready for administrator/expert signature;
* ordinary-course business metadata;
* an optional Ed25519 manifest signature (public key never shipped);
* a standalone ``verify.py`` for offline digest/seal/signature checks.

Technical integrity inputs only: this module makes no legal-admissibility or
certification claim. Admissibility and record classification are determinations
for a court.
"""

from __future__ import annotations

import hashlib
import io
import json
import uuid
import zipfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aegis.core.forensic_bundle import canonical_jcs_bytes
from aegis.core.mmr import (
    MMR_PROOF_VERSION_V2,
    MerkleMountainRange,
    MMRInclusionProofV1,
)

_MAX_BUNDLE_BYTES = 64 * 1024 * 1024
_MAX_NODES = 1_000
_BUNDLE_VERSION = "aegis-court-ready-bundle-v1"
_REQUIRED_FILES = (
    "manifest.json",
    "mmr_proofs.json",
    "signatures.json",
    "technical_certificate.json",
    "business_context.json",
    "verify.py",
)


class CourtReadyBundleError(ValueError):
    """The requested court-ready bundle cannot be built under the contract."""


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha512(payload: bytes) -> str:
    return hashlib.sha512(payload).hexdigest()


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()


def _utc_text(value: datetime) -> str:
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _validate_common(
    operator: str,
    acquisition_reason: str,
    time_synchronization_method: str,
    nodes: Sequence[Any],
) -> None:
    if not operator.strip() or len(operator) > 200:
        raise CourtReadyBundleError("operator must contain 1-200 characters")
    if not acquisition_reason.strip() or len(acquisition_reason) > 500:
        raise CourtReadyBundleError("acquisition_reason must contain 1-500 characters")
    if not time_synchronization_method.strip() or len(time_synchronization_method) > 200:
        raise CourtReadyBundleError("time_synchronization_method must contain 1-200 characters")
    if not nodes:
        raise CourtReadyBundleError("a court-ready bundle requires at least one audit node")
    if len(nodes) > _MAX_NODES:
        raise CourtReadyBundleError(f"a court-ready bundle is limited to {_MAX_NODES} nodes")


def _record_payload(node: Any) -> tuple[bytes, dict[str, Any]]:
    record = dict(node.to_dict())
    record["node_hash"] = node.node_hash
    payload = json.dumps(
        record, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return payload, record


def _validated_proof(node: Any) -> dict[str, Any]:
    raw_proof = getattr(node, "mmr_proof", None)
    leaf_hash = getattr(node, "mmr_leaf_hash", "")
    if not isinstance(raw_proof, dict) or not leaf_hash:
        raise CourtReadyBundleError(
            f"node {getattr(node, 'state_id', '?')!r} lacks an MMR v2 inclusion proof"
        )
    try:
        proof = MMRInclusionProofV1.from_dict(raw_proof)
    except (TypeError, ValueError, KeyError) as exc:
        raise CourtReadyBundleError(
            f"node {node.state_id!r} has a malformed MMR proof: {exc}"
        ) from exc
    if proof.version != MMR_PROOF_VERSION_V2:
        raise CourtReadyBundleError(f"node {node.state_id!r} proof is not MMR v2 ({proof.version})")
    if not MerkleMountainRange.verify_portable_inclusion_hash(leaf_hash, proof, node.merkle_root):
        raise CourtReadyBundleError(
            f"node {node.state_id!r} MMR v2 inclusion proof does not verify"
        )
    return {
        "state_id": node.state_id,
        "node_hash": node.node_hash,
        "leaf_hash": leaf_hash,
        "leaf_index": node.mmr_leaf_index,
        "leaf_count": node.mmr_leaf_count,
        "root": node.merkle_root,
        "proof": raw_proof,
    }


def _signature_entries(nodes: Sequence[Any]) -> list[dict[str, Any]]:
    from aegis.core.crypto_audit import node_signature_assurance  # noqa: PLC0415

    entries: list[dict[str, Any]] = []
    for node in nodes:
        if not getattr(node, "signature", ""):
            raise CourtReadyBundleError(f"node {node.state_id!r} is unsigned")
        entries.append(
            {
                "state_id": node.state_id,
                "node_hash": node.node_hash,
                "scheme": node.signature_scheme,
                "assurance": node_signature_assurance(node).value,
                "signature": node.signature,
                "public_key": node.public_key,
            }
        )
    return entries


def _business_context(
    nodes: Sequence[Any],
    context: Mapping[str, Any] | None,
    time_sync: str,
    created: datetime,
) -> dict[str, Any]:
    result = dict(context or {})
    result.setdefault("logging_policy", "continuous_audit_logging")
    result["models"] = sorted({str(getattr(node, "model", "")) for node in nodes})
    result["time_synchronization_method"] = time_sync
    result["bundle_generated_at"] = _utc_text(created)
    result["business_context_timestamps"] = [
        {"state_id": node.state_id, "timestamp_utc": _iso(node.timestamp)} for node in nodes
    ]
    result["signer_annotations"] = [
        {
            "state_id": node.state_id,
            "signer_name": getattr(node, "signer_name", ""),
            "signature_meaning": getattr(node, "signature_meaning", ""),
        }
        for node in nodes
    ]
    result["capture_hashes"] = [
        {"state_id": node.state_id, "capture_hash": getattr(node, "capture_hash", "")}
        for node in nodes
    ]
    result["context_note"] = (
        "Metadata reflects ordinary-course logging for review under "
        "record-of-regularly-conducted-activity rules; classification is for the court."
    )
    return result


def _certificate(
    *,
    bundle_id: str,
    created: datetime,
    operator: str,
    reason: str,
    time_sync: str,
    signature_entries: list[dict[str, Any]],
    signed_manifest: bool,
    rfc3161: dict[str, Any],
    node_count: int,
    scope_start: str | None,
    scope_end: str | None,
) -> dict[str, Any]:
    schemes = sorted({entry["scheme"] for entry in signature_entries})
    return {
        "certificate_version": "aegis-court-ready-certificate-v1",
        "bundle_id": bundle_id,
        "generated_at": _utc_text(created),
        "operator": operator.strip(),
        "acquisition_reason": reason.strip(),
        "scope_start": scope_start,
        "scope_end": scope_end,
        "record_count": node_count,
        "algorithms": {
            "record_hashes": ["SHA-256", "SHA-512"],
            "mmr": "MMR v2 (aegis-mmr-inclusion-v2, domain-separated binary)",
            "node_signature_schemes": schemes,
            "manifest_signature": "Ed25519" if signed_manifest else "none",
        },
        "time_synchronization_method": time_sync,
        "rfc3161": rfc3161,
        "offline_verification": (
            "1) Extract the archive and run: python verify.py\n"
            "2) With a pinned manifest key: AEGIS_PUBLIC_KEY_HEX=<hex> python verify.py\n"
            "3) Independent tool check: aegis-sdk verify --bundle <bundle.zip>\n"
            "4) RFC 3161 token (when included): openssl ts -verify -in rfc3161/token.tsr "
            "-data <records_sha256> -CAfile <tsa-ca.pem>"
        ),
        "signature_block_ready_for_completion": True,
        "signature_block": {
            "administrator_name": "",
            "administrator_signature": "",
            "date": "",
            "expert_witness_name": "",
            "expert_witness_signature": "",
        },
        "boundary": (
            "Technical integrity inputs only; legal admissibility and record "
            "classification are determinations for a court."
        ),
    }


def _certificate_markdown(certificate: dict[str, Any]) -> bytes:
    lines = [
        "# Technical certificate (pre-filled; signature block pending)",
        "",
        f"- Bundle ID: {certificate['bundle_id']}",
        f"- Generated UTC: {certificate['generated_at']}",
        f"- Operator/exporter: {certificate['operator']}",
        f"- Acquisition reason: {certificate['acquisition_reason']}",
        f"- Records: {certificate['record_count']}",
        f"- Record hashes: {', '.join(certificate['algorithms']['record_hashes'])}",
        f"- MMR: {certificate['algorithms']['mmr']}",
        f"- Node signature schemes: {', '.join(certificate['algorithms']['node_signature_schemes'])}",
        f"- Manifest signature: {certificate['algorithms']['manifest_signature']}",
        f"- Time synchronization: {certificate['time_synchronization_method']}",
        "",
        "## Offline verification",
        "",
        certificate["offline_verification"],
        "",
        "## Administrator / custodian attestation",
        "",
        "Name: ____________________  Signature: ____________________  Date: ____________",
        "",
        "## Expert witness attestation",
        "",
        "Name: ____________________  Signature: ____________________  Date: ____________",
        "",
        certificate["boundary"],
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def _verify_script(manifest_sha256: str, file_digests: list[dict[str, Any]], signed: bool) -> bytes:
    digests_json = json.dumps(
        [
            {"name": row["name"], "sha256": row["sha256"], "sha512": row["sha512"]}
            for row in file_digests
        ],
        sort_keys=True,
        separators=(",", ":"),
    )
    script = f'''#!/usr/bin/env python3
"""Standalone offline verifier for this court-ready bundle."""
import hashlib, json, os, sys
from pathlib import Path

DIGESTS = json.loads({digests_json!r})
MANIFEST_SHA256 = {manifest_sha256!r}
SIGNED = {signed!r}

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def main() -> int:
    root = Path(__file__).resolve().parent
    errors = []
    for row in DIGESTS:
        p = root / row["name"]
        if not p.is_file():
            errors.append(f"missing {{row['name']}}")
            continue
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            errors.append(f"sha256 mismatch {{row['name']}}")
        if hashlib.sha512(data).hexdigest() != row["sha512"]:
            errors.append(f"sha512 mismatch {{row['name']}}")
    manifest_bytes = (root / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    seal = manifest.pop("manifest_payload_sha256", None)
    if hashlib.sha256(_canonical(manifest)).hexdigest() != seal:
        errors.append("manifest seal mismatch")
    sig_path = root / "manifest.json.sig"
    if SIGNED or sig_path.exists():
        pin = os.environ.get("AEGIS_PUBLIC_KEY_HEX", "").strip()
        if not pin:
            errors.append("pinned public key required (AEGIS_PUBLIC_KEY_HEX)")
        elif not sig_path.is_file():
            errors.append("manifest.json.sig missing")
        else:
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
                    sig_path.read_bytes(), manifest_bytes
                )
            except Exception:
                errors.append("manifest signature invalid")
    status = "PASS" if not errors else "FAIL"
    print(json.dumps({{"status": status, "errors": errors, "manifest_sha256": MANIFEST_SHA256}}))
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main())
'''
    return script.encode("utf-8")


def build_court_ready_bundle(
    nodes: Sequence[Any],
    *,
    operator: str,
    acquisition_reason: str,
    time_synchronization_method: str = "not-specified",
    business_context: Mapping[str, Any] | None = None,
    rfc3161_token: bytes | None = None,
    rfc3161_subject_sha256: str | None = None,
    rfc3161_tsa_url: str = "",
    manifest_signing_key: bytes | None = None,
    generated_at: datetime | None = None,
    scope_start: datetime | None = None,
    scope_end: datetime | None = None,
    max_bundle_bytes: int = _MAX_BUNDLE_BYTES,
) -> bytes:
    """Build a deterministic court-ready ZIP from real audit ledger nodes."""
    _validate_common(operator, acquisition_reason, time_synchronization_method, nodes)
    if max_bundle_bytes < 1 or max_bundle_bytes > _MAX_BUNDLE_BYTES:
        raise CourtReadyBundleError("invalid bundle byte limit")
    created = (generated_at or datetime.now(tz=UTC)).astimezone(UTC).replace(microsecond=0)
    proofs = [_validated_proof(node) for node in nodes]
    signatures = _signature_entries(nodes)
    files: dict[str, bytes] = {}
    record_entries: list[dict[str, Any]] = []
    record_chunks: list[bytes] = []
    for index, node in enumerate(nodes):
        payload, _record = _record_payload(node)
        name = f"records/{index:04d}.json"
        files[name] = payload
        record_chunks.append(payload)
        record_entries.append(
            {
                "file": name,
                "sha256": _sha256(payload),
                "sha512": _sha512(payload),
                "state_id": node.state_id,
                "node_hash": node.node_hash,
            }
        )
    records_sha256 = _sha256(b"".join(record_chunks))
    if rfc3161_token is not None:
        if (
            not isinstance(rfc3161_subject_sha256, str)
            or len(rfc3161_subject_sha256) != 64
            or rfc3161_subject_sha256 != records_sha256
        ):
            raise CourtReadyBundleError(
                "rfc3161_subject_sha256 must match the bundle records_sha256 (64 hex chars)"
            )
        files["rfc3161/token.tsr"] = bytes(rfc3161_token)
    files["mmr_proofs.json"] = json.dumps(
        {"version": MMR_PROOF_VERSION_V2, "proofs": proofs},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    files["signatures.json"] = json.dumps(
        {"signatures": signatures}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    signed_manifest = manifest_signing_key is not None
    rfc3161_decl = {
        "included": rfc3161_token is not None,
        "token_file": "rfc3161/token.tsr" if rfc3161_token is not None else None,
        "subject_sha256": rfc3161_subject_sha256,
        "tsa_url": rfc3161_tsa_url,
    }
    iso_start = _utc_text(scope_start) if scope_start else None
    iso_end = _utc_text(scope_end) if scope_end else None
    bundle_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aegis:{records_sha256}:{_utc_text(created)}"))
    certificate = _certificate(
        bundle_id=bundle_id,
        created=created,
        operator=operator,
        reason=acquisition_reason,
        time_sync=time_synchronization_method,
        signature_entries=signatures,
        signed_manifest=signed_manifest,
        rfc3161=rfc3161_decl,
        node_count=len(nodes),
        scope_start=iso_start,
        scope_end=iso_end,
    )
    files["technical_certificate.json"] = json.dumps(
        certificate, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    files["technical_certificate.md"] = _certificate_markdown(certificate)
    files["business_context.json"] = json.dumps(
        _business_context(nodes, business_context, time_synchronization_method, created),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    file_digests = [
        {
            "name": name,
            "sha256": _sha256(payload),
            "sha512": _sha512(payload),
            "size": len(payload),
        }
        for name, payload in sorted(files.items())
    ]
    manifest_payload: dict[str, Any] = {
        "bundle_version": _BUNDLE_VERSION,
        "created_at": _utc_text(created),
        "operator": operator.strip(),
        "acquisition_reason": acquisition_reason.strip(),
        "scope_start": iso_start,
        "scope_end": iso_end,
        "node_count": len(nodes),
        "records_sha256": records_sha256,
        "records": record_entries,
        "files": file_digests,
        "mmr_proofs_sha256": _sha256(files["mmr_proofs.json"]),
        "limitations": [
            "technical integrity inputs only",
            "legal admissibility and record classification are for a court",
            "verify roots and certificates against independently trusted sources",
        ],
    }
    payload_seal = _sha256(canonical_jcs_bytes(manifest_payload))
    manifest = canonical_jcs_bytes({**manifest_payload, "manifest_payload_sha256": payload_seal})
    files["manifest.json"] = manifest
    if manifest_signing_key is not None:
        if len(manifest_signing_key) != 32:
            raise CourtReadyBundleError(
                f"Ed25519 private key must be 32 bytes, got {len(manifest_signing_key)}"
            )
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
            Ed25519PrivateKey,
        )

        signer = Ed25519PrivateKey.from_private_bytes(manifest_signing_key)
        files["manifest.json.sig"] = signer.sign(manifest)
    files["verify.py"] = _verify_script(_sha256(manifest), file_digests, signed_manifest)
    return _zip_files(files, created, max_bundle_bytes)


def _zip_files(files: dict[str, bytes], created: datetime, max_bundle_bytes: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, payload in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=created.timetuple()[:6])
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name == "verify.py" else 0o644) << 16
            zf.writestr(info, payload)
    result = buffer.getvalue()
    if len(result) > max_bundle_bytes:
        raise CourtReadyBundleError("court-ready bundle exceeds the configured byte limit")
    return result


class CourtReadyVerification:
    """Result of :func:`verify_court_ready_bundle`."""

    def __init__(
        self,
        valid: bool,
        errors: tuple[str, ...],
        manifest: dict[str, Any] | None,
        files_checked: int,
        proofs_checked: int,
    ) -> None:
        self.valid = valid
        self.errors = errors
        self.manifest = manifest
        self.files_checked = files_checked
        self.proofs_checked = proofs_checked


def _verify_manifest_seal(manifest: dict[str, Any]) -> str | None:
    seal = manifest.get("manifest_payload_sha256")
    if not isinstance(seal, str):
        return "manifest is missing manifest_payload_sha256"
    body = {key: value for key, value in manifest.items() if key != "manifest_payload_sha256"}
    try:
        expected = _sha256(canonical_jcs_bytes(body))
    except Exception as exc:
        return f"manifest canonicalization failed: {exc}"
    if expected != seal:
        return "manifest seal mismatch"
    return None


def _verify_files(entries: dict[str, bytes], manifest: dict[str, Any]) -> tuple[list[str], int]:
    errors: list[str] = []
    checked = 0
    for row in manifest.get("files", []):
        name = row.get("name")
        payload = entries.get(name) if isinstance(name, str) else None
        if payload is None:
            errors.append(f"missing file {name}")
            continue
        checked += 1
        if _sha256(payload) != row.get("sha256"):
            errors.append(f"sha256 mismatch {name}")
        if _sha512(payload) != row.get("sha512"):
            errors.append(f"sha512 mismatch {name}")
        if len(payload) != row.get("size"):
            errors.append(f"size mismatch {name}")
    return errors, checked


def _verify_records(
    entries: dict[str, bytes], manifest: dict[str, Any]
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    errors: list[str] = []
    by_state: dict[str, dict[str, Any]] = {}
    chunks: list[bytes] = []
    for row in manifest.get("records", []):
        name = row.get("file")
        payload = entries.get(name) if isinstance(name, str) else None
        if payload is None:
            errors.append(f"missing record {name}")
            continue
        chunks.append(payload)
        if _sha256(payload) != row.get("sha256"):
            errors.append(f"record sha256 mismatch {name}")
        if _sha512(payload) != row.get("sha512"):
            errors.append(f"record sha512 mismatch {name}")
        try:
            record = json.loads(payload)
        except ValueError:
            errors.append(f"record JSON invalid {name}")
            continue
        if record.get("node_hash") != row.get("node_hash"):
            errors.append(f"record node_hash mismatch {name}")
        by_state[str(row.get("state_id"))] = record
    if chunks and _sha256(b"".join(chunks)) != manifest.get("records_sha256"):
        errors.append("records_sha256 mismatch")
    return errors, by_state


def _verify_proofs(
    entries: dict[str, bytes], records: dict[str, dict[str, Any]]
) -> tuple[list[str], int]:
    errors: list[str] = []
    checked = 0
    try:
        document = json.loads(entries["mmr_proofs.json"])
    except (KeyError, ValueError):
        return ["mmr_proofs.json missing or invalid"], 0
    if document.get("version") != MMR_PROOF_VERSION_V2:
        errors.append("mmr_proofs.json version is not v2")
    for item in document.get("proofs", []):
        try:
            proof = MMRInclusionProofV1.from_dict(item["proof"])
            if proof.version != MMR_PROOF_VERSION_V2:
                errors.append(f"proof for {item.get('state_id')} is not v2")
                continue
            ok = MerkleMountainRange.verify_portable_inclusion_hash(
                str(item["leaf_hash"]), proof, str(item["root"])
            )
            record = records.get(str(item.get("state_id")))
            if record is None or record.get("merkle_root") != item["root"]:
                ok = False
            if not ok:
                errors.append(f"MMR proof invalid for {item.get('state_id')}")
                continue
            checked += 1
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"MMR proof malformed: {exc}")
    return errors, checked


def _verify_signature(
    entries: dict[str, bytes],
    manifest_bytes: bytes,
    trusted_public_key_hex: str | None,
) -> list[str]:
    signature = entries.get("manifest.json.sig")
    if trusted_public_key_hex is None:
        if signature is not None:
            return ["manifest signature present but no pinned public key provided"]
        return []
    if signature is None:
        return ["trusted public key supplied but manifest.json.sig is missing"]
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_public_key_hex))
        public.verify(signature, manifest_bytes)
    except (InvalidSignature, ValueError, TypeError):
        return ["manifest signature invalid"]
    return []


def verify_court_ready_bundle(
    bundle: bytes, *, trusted_public_key_hex: str | None = None
) -> CourtReadyVerification:
    """Verify a court-ready bundle's files, seal, proofs and optional signature."""
    try:
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            entries = {name: archive.read(name) for name in archive.namelist()}
    except (zipfile.BadZipFile, OSError):
        return CourtReadyVerification(False, ("bundle is not a readable ZIP",), None, 0, 0)
    errors: list[str] = []
    for required in _REQUIRED_FILES:
        if required not in entries:
            errors.append(f"missing required file {required}")
    if "manifest.json" not in entries:
        return CourtReadyVerification(False, tuple(errors), None, 0, 0)
    manifest_bytes = entries["manifest.json"]
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError:
        return CourtReadyVerification(
            False, tuple(errors + ["manifest.json is invalid JSON"]), None, 0, 0
        )
    seal_error = _verify_manifest_seal(manifest)
    if seal_error:
        errors.append(seal_error)
    file_errors, files_checked = _verify_files(entries, manifest)
    errors.extend(file_errors)
    record_errors, records = _verify_records(entries, manifest)
    errors.extend(record_errors)
    proof_errors, proofs_checked = _verify_proofs(entries, records)
    errors.extend(proof_errors)
    errors.extend(_verify_signature(entries, manifest_bytes, trusted_public_key_hex))
    certificate = entries.get("technical_certificate.json")
    if certificate is not None:
        try:
            cert = json.loads(certificate)
            rfc = cert.get("rfc3161", {})
            if rfc.get("included"):
                if "rfc3161/token.tsr" not in entries:
                    errors.append("RFC 3161 token declared but missing")
                if rfc.get("subject_sha256") != manifest.get("records_sha256"):
                    errors.append("RFC 3161 subject does not match records_sha256")
            if cert.get("signature_block_ready_for_completion") is not True:
                errors.append("technical certificate is not marked ready for completion")
        except ValueError:
            errors.append("technical_certificate.json is invalid JSON")
    return CourtReadyVerification(
        valid=not errors,
        errors=tuple(errors),
        manifest=manifest,
        files_checked=files_checked,
        proofs_checked=proofs_checked,
    )


__all__ = [
    "CourtReadyBundleError",
    "CourtReadyVerification",
    "build_court_ready_bundle",
    "verify_court_ready_bundle",
]
