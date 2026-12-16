# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""EU AI Act Article 12 event projection and ISO/IEC 42001 AIMS report exporter.

Article 12 logging inputs are projected from real ledger nodes (model/provider/
version, sources consulted, session duration, human-oversight identifier,
prompt/response hashes, timestamps, outcome). Missing metadata is reported as
``null`` plus a ``missing_fields`` entry rather than invented.

The AIMS exporter produces a signed periodic report with blocked-incident
metrics, WAF verdict counts, policy/WAF change traceability and access-log
digests for management review; it is not a certification.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegis.core.forensic_bundle import canonical_jcs_bytes

_ARTICLE12_SCHEMA = "aegis-eu-ai-act-article12-event-v1"
_AIMS_SCHEMA = "aegis-iso-iec-42001-aims-report-v1"
_MAX_REPORT_ENTRIES = 1_000


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()


def _utc_text(value: datetime, label: str) -> str:
    if value.tzinfo is None:
        raise ValueError(f"{label} must be timezone-aware")
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _finite_nonnegative(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number < 0:
        return None
    return number


def _nonempty_str(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _sources_consulted(node: Any, params: Mapping[str, Any]) -> list[dict[str, str]]:
    sources: list[dict[str, str]] = []
    capture = node.capture if isinstance(getattr(node, "capture", None), dict) else {}
    for call in capture.get("tool_calls", []) or []:
        if isinstance(call, Mapping) and _nonempty_str(call.get("name")):
            sources.append({"kind": "tool_call", "name": str(call["name"])})
    for skill in capture.get("skills", []) or []:
        if isinstance(skill, Mapping) and _nonempty_str(skill.get("name")):
            sources.append({"kind": "skill", "name": str(skill["name"])})
    for server in capture.get("mcp", []) or []:
        if not isinstance(server, Mapping):
            continue
        label = _nonempty_str(server.get("name")) or _nonempty_str(server.get("url"))
        if label:
            sources.append({"kind": "mcp_server", "name": label})
    for attachment in capture.get("attachments", []) or []:
        if isinstance(attachment, Mapping) and _nonempty_str(attachment.get("sha256")):
            sources.append({"kind": "attachment", "name": str(attachment["sha256"])})
    declared = params.get("sources_consulted")
    if isinstance(declared, list):
        for item in declared:
            label = _nonempty_str(item)
            if label:
                sources.append({"kind": "declared", "name": label})
    return sources


def article12_event(node: Any) -> dict[str, Any]:
    """Project one audit node into an EU AI Act Article 12 logging event."""
    params = (
        node.sampling_params if isinstance(getattr(node, "sampling_params", None), dict) else {}
    )
    capture = node.capture if isinstance(getattr(node, "capture", None), dict) else {}
    provider = _nonempty_str(params.get("model_provider")) or _nonempty_str(
        capture.get("model_provider")
    )
    version = _nonempty_str(params.get("model_version")) or _nonempty_str(
        capture.get("model_version")
    )
    duration = _finite_nonnegative(params.get("elapsed_seconds"))
    oversight_id = _nonempty_str(params.get("human_oversight_id")) or _nonempty_str(
        getattr(node, "signer_name", "")
    )
    oversight_name = _nonempty_str(getattr(node, "signer_name", ""))
    authorized = _nonempty_str(
        params.get("authority_authorization_id") or params.get("authorized_action")
    )
    missing: list[str] = []
    if provider is None:
        missing.append("model_provider")
    if version is None:
        missing.append("model_version")
    if duration is None:
        missing.append("session_duration_seconds")
    if oversight_id is None:
        missing.append("human_oversight_identifier")
    from aegis.core.crypto_audit import node_signature_assurance  # noqa: PLC0415

    return {
        "schema": _ARTICLE12_SCHEMA,
        "event_id": node.state_id,
        "timestamp_utc": _iso(node.timestamp),
        "tenant_id": node.tenant_id,
        "model": node.model,
        "model_provider": provider,
        "model_version": version,
        "endpoint": node.endpoint,
        "request_hash": node.request_hash,
        "response_hash": node.response_hash,
        "sources_consulted": _sources_consulted(node, params),
        "session_duration_seconds": duration,
        "human_oversight": {
            "identifier": oversight_id,
            "name": oversight_name,
            "signature_meaning": _nonempty_str(getattr(node, "signature_meaning", "")),
            "authorized_action": authorized,
        },
        "outcome": {
            "status": node.status,
            "waf_verdict": node.waf_verdict,
        },
        "signature": {
            "scheme": node.signature_scheme,
            "assurance": node_signature_assurance(node).value,
        },
        "missing_fields": missing,
    }


def build_article12_export(
    nodes: Iterable[Any],
    *,
    tenant_id: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> list[dict[str, Any]]:
    """Project nodes into Article 12 events with optional tenant/time filters."""
    start_ts = start_time.timestamp() if start_time is not None else None
    end_ts = end_time.timestamp() if end_time is not None else None
    result: list[dict[str, Any]] = []
    for node in nodes:
        if tenant_id is not None and node.tenant_id != tenant_id:
            continue
        if start_ts is not None and node.timestamp < start_ts:
            continue
        if end_ts is not None and node.timestamp > end_ts:
            continue
        result.append(article12_event(node))
    return result


def _sanitize(value: object) -> object:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, Mapping):
        return {str(key): _sanitize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    return str(value)


def _bounded_entries(entries: Sequence[Mapping[str, Any]] | None) -> dict[str, Any]:
    if entries is None:
        return {
            "provided": False,
            "count": 0,
            "entries": [],
            "truncated": False,
            "digest_sha256": None,
        }
    sanitized = [_sanitize(dict(entry)) for entry in entries]
    encoded = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "provided": True,
        "count": len(sanitized),
        "entries": sanitized[:_MAX_REPORT_ENTRIES],
        "truncated": len(sanitized) > _MAX_REPORT_ENTRIES,
        "digest_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
    }


def _snapshot(source: Any) -> tuple[list[Any], bool | None, str | None]:
    if hasattr(source, "chain_snapshot"):
        nodes = list(source.chain_snapshot())
        integrity: bool | None = None
        assurance: str | None = None
        if hasattr(source, "verify_integrity"):
            integrity = bool(source.verify_integrity()[0])
        if hasattr(source, "signature_assurance"):
            assurance = str(source.signature_assurance)
        return nodes, integrity, assurance
    return list(source), None, None


def build_aims_report(
    source: Any,
    *,
    period_start: datetime,
    period_end: datetime,
    generated_at: datetime | None = None,
    operator: str = "",
    tenant_id: str | None = None,
    policy_changes: Sequence[Mapping[str, Any]] | None = None,
    access_logs: Sequence[Mapping[str, Any]] | None = None,
    signing_key: bytes | None = None,
) -> dict[str, Any]:
    """Build a signed ISO/IEC 42001 AIMS evidence report for a period."""
    start_text = _utc_text(period_start, "period_start")
    end_text = _utc_text(period_end, "period_end")
    if period_start >= period_end:
        raise ValueError("period_start must precede period_end")
    created = (generated_at or datetime.now(tz=UTC)).astimezone(UTC).replace(microsecond=0)
    nodes, integrity, assurance = _snapshot(source)
    if tenant_id is not None:
        nodes = [node for node in nodes if node.tenant_id == tenant_id]
    start_ts, end_ts = period_start.timestamp(), period_end.timestamp()
    selected = [node for node in nodes if start_ts <= node.timestamp <= end_ts]
    blocked: list[dict[str, Any]] = []
    waf_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    scheme_counts: Counter[str] = Counter()
    for node in selected:
        waf = node.waf_verdict or "unrecorded"
        waf_counts[waf] += 1
        status_counts[str(node.status)] += 1
        scheme_counts[str(node.signature_scheme)] += 1
        if node.status == "rejected" or node.waf_verdict == "blocked":
            params = node.sampling_params if isinstance(node.sampling_params, dict) else {}
            blocked.append(
                {
                    "state_id": node.state_id,
                    "timestamp_utc": _iso(node.timestamp),
                    "tenant_id": node.tenant_id,
                    "endpoint": node.endpoint,
                    "status": node.status,
                    "waf_verdict": node.waf_verdict,
                    "rejection_code": _sanitize(params.get("rejection_code")),
                    "reason_category": _sanitize(params.get("reason_category")),
                }
            )
    report: dict[str, Any] = {
        "schema": _AIMS_SCHEMA,
        "generated_at_utc": created.isoformat().replace("+00:00", "Z"),
        "period_start_utc": start_text,
        "period_end_utc": end_text,
        "operator": operator[:200],
        "scope": {
            "total_events": len(selected),
            "tenants": sorted({str(node.tenant_id) for node in selected}),
            "models": sorted({str(node.model) for node in selected}),
        },
        "integrity": {
            "ledger_integrity_valid": integrity,
            "signature_assurance": assurance,
        },
        "metrics": {
            "committed_events": status_counts.get("committed", 0),
            "rejected_events": status_counts.get("rejected", 0),
            "blocked_incidents": len(blocked),
            "blocked_incidents_detail": blocked[:_MAX_REPORT_ENTRIES],
            "blocked_incidents_truncated": len(blocked) > _MAX_REPORT_ENTRIES,
            "event_status_counts": dict(sorted(status_counts.items())),
            "waf_verdict_counts": dict(sorted(waf_counts.items())),
            "signature_scheme_counts": dict(sorted(scheme_counts.items())),
        },
        "policy_waf_changes": _bounded_entries(policy_changes),
        "access_logs": _bounded_entries(access_logs),
        "limitations": [
            "technical metrics for AIMS management review; certification requires an accredited body",
            "raw prompts/responses are not retained by the ledger; hashes are reported",
        ],
    }
    return _sign_report(report, signing_key)


def _report_body(report: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in report.items() if key != "signature"}


def _sign_report(report: dict[str, Any], signing_key: bytes | None) -> dict[str, Any]:
    if signing_key is None:
        report["signature"] = None
        return report
    if len(signing_key) != 32:
        raise ValueError(f"Ed25519 private key must be 32 bytes, got {len(signing_key)}")
    signer = Ed25519PrivateKey.from_private_bytes(signing_key)
    body = canonical_jcs_bytes(_report_body(report))
    report["signature"] = {
        "scheme": "Ed25519",
        "value": signer.sign(body).hex(),
        "public_key_sha256": hashlib.sha256(signer.public_key().public_bytes_raw()).hexdigest(),
    }
    return report


def verify_aims_report(report: Mapping[str, Any], trusted_public_key_hex: str) -> bool:
    """Verify the Ed25519 signature over the canonical report body."""
    signature = report.get("signature")
    if not isinstance(signature, Mapping) or signature.get("scheme") != "Ed25519":
        return False
    value = signature.get("value")
    if not isinstance(value, str):
        return False
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_public_key_hex))
        public_key.verify(bytes.fromhex(value), canonical_jcs_bytes(_report_body(report)))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


__all__ = [
    "article12_event",
    "build_aims_report",
    "build_article12_export",
    "verify_aims_report",
]
