# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""EU AI Act Article 12 event projection and ISO/IEC 42001 AIMS report tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.core.ai_act_evidence import (
    article12_event,
    build_aims_report,
    build_article12_export,
    verify_aims_report,
)
from aegis.core.crypto_audit import CryptographicAuditLedger

SEED = bytes(range(32))


def _public_hex() -> str:
    return Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw().hex()


def _ledger(tmp_path: Path) -> CryptographicAuditLedger:
    return CryptographicAuditLedger(
        persistence_path=str(tmp_path / "audit.jsonl"), signing_key="ai-act-test-key"
    )


def _capture() -> dict:
    return {
        "version": "aegis-capture/v2",
        "tool_calls": [{"name": "web_search"}],
        "skills": [{"name": "legal-review", "used": True}],
        "mcp": [{"name": "case-law", "url": "https://mcp.example.test"}],
        "attachments": [{"sha256": "ab" * 32}],
    }


def _commit_full(ledger: CryptographicAuditLedger, state_id: str = "evt-1") -> object:
    return ledger.commit_forensic(
        state_id=state_id,
        request_bytes=b'{"prompt":"secret prompt"}',
        response_bytes=b'{"answer":"secret answer"}',
        tenant_id="tenant-a",
        model="model-v1",
        endpoint="chat.completions",
        sampling_params={
            "model_provider": "Acme AI",
            "model_version": "2026.12",
            "elapsed_seconds": 1.25,
            "human_oversight_id": "op-42",
        },
        signer_name="Dr. Reviewer",
        signature_meaning="approved",
        waf_verdict="passed",
        capture_manifest=_capture(),
    )


def test_article12_event_projects_required_fields(tmp_path: Path) -> None:
    with _ledger(tmp_path) as ledger:
        node = _commit_full(ledger)
        event = article12_event(node)

    assert event["schema"] == "aegis-eu-ai-act-article12-event-v1"
    assert event["event_id"] == "evt-1"
    assert event["model"] == "model-v1"
    assert event["model_provider"] == "Acme AI"
    assert event["model_version"] == "2026.12"
    assert event["session_duration_seconds"] == 1.25
    assert event["human_oversight"]["identifier"] == "op-42"
    assert event["human_oversight"]["name"] == "Dr. Reviewer"
    assert event["request_hash"]
    assert event["response_hash"]
    assert event["missing_fields"] == []
    kinds = {(source["kind"], source["name"]) for source in event["sources_consulted"]}
    assert ("tool_call", "web_search") in kinds
    assert ("skill", "legal-review") in kinds
    assert ("mcp_server", "case-law") in kinds
    assert ("attachment", "ab" * 32) in kinds
    assert "secret prompt" not in json.dumps(event)


def test_article12_event_reports_missing_fields_without_inventing(tmp_path: Path) -> None:
    with _ledger(tmp_path) as ledger:
        node = ledger.commit_forensic(
            state_id="minimal",
            request_bytes=b"{}",
            tenant_id="tenant-b",
            model="model-x",
        )
        event = article12_event(node)

    assert event["model_provider"] is None
    assert event["model_version"] is None
    assert event["session_duration_seconds"] is None
    assert event["human_oversight"]["identifier"] is None
    assert set(event["missing_fields"]) == {
        "model_provider",
        "model_version",
        "session_duration_seconds",
        "human_oversight_identifier",
    }


def test_article12_export_filters_tenant_and_window(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    with _ledger(tmp_path) as ledger:
        _commit_full(ledger, "a-1")
        ledger.commit_forensic(
            state_id="b-1",
            request_bytes=b"{}",
            tenant_id="tenant-b",
            model="model-v1",
        )
        events = build_article12_export(
            ledger.chain_snapshot(),
            tenant_id="tenant-a",
            start_time=now - timedelta(minutes=5),
            end_time=now + timedelta(minutes=5),
        )
        outside = build_article12_export(
            ledger.chain_snapshot(),
            start_time=now + timedelta(hours=1),
            end_time=now + timedelta(hours=2),
        )

    assert [event["event_id"] for event in events] == ["a-1"]
    assert outside == []


def _seed_aims_ledger(tmp_path: Path) -> CryptographicAuditLedger:
    ledger = _ledger(tmp_path)
    _commit_full(ledger, "ok-1")
    ledger.commit_forensic(
        state_id="blocked-waf",
        request_bytes=b"{}",
        tenant_id="tenant-a",
        model="model-v1",
        waf_verdict="blocked",
    )
    ledger.commit_rejection(
        request_bytes=b"{}",
        rejection_code=403,
        reason_category="policy",
        tenant_id="tenant-a",
    )
    return ledger


def test_aims_report_metrics_and_signature(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    with _seed_aims_ledger(tmp_path) as ledger:
        report = build_aims_report(
            ledger,
            period_start=now - timedelta(minutes=5),
            period_end=now + timedelta(minutes=5),
            generated_at=now,
            operator="Compliance Officer",
            policy_changes=[{"policy": "waf-block", "at": "2026-12-15T00:00:00Z"}],
            access_logs=[{"actor": "auditor-1", "action": "read"}],
            signing_key=SEED,
        )

    assert report["schema"] == "aegis-iso-iec-42001-aims-report-v1"
    metrics = report["metrics"]
    assert metrics["committed_events"] == 2
    assert metrics["rejected_events"] == 1
    assert metrics["blocked_incidents"] == 2
    assert metrics["waf_verdict_counts"] == {"blocked": 1, "passed": 1, "unrecorded": 1}
    assert report["policy_waf_changes"]["provided"] is True
    assert report["policy_waf_changes"]["count"] == 1
    assert report["access_logs"]["provided"] is True
    assert report["access_logs"]["count"] == 1
    assert report["integrity"]["ledger_integrity_valid"] is True
    assert verify_aims_report(report, _public_hex()) is True


def test_aims_report_rejects_tampering_and_wrong_key(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    with _seed_aims_ledger(tmp_path) as ledger:
        report = build_aims_report(
            ledger,
            period_start=now - timedelta(minutes=5),
            period_end=now + timedelta(minutes=5),
            signing_key=SEED,
        )

    tampered = json.loads(json.dumps(report))
    tampered["metrics"]["blocked_incidents"] = 999
    assert verify_aims_report(tampered, _public_hex()) is False
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    assert verify_aims_report(report, other) is False


def test_aims_report_without_key_is_explicitly_unsigned(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    with _seed_aims_ledger(tmp_path) as ledger:
        report = build_aims_report(
            ledger,
            period_start=now - timedelta(minutes=5),
            period_end=now + timedelta(minutes=5),
        )
    assert report["signature"] is None
    assert report["policy_waf_changes"]["provided"] is False
    assert verify_aims_report(report, _public_hex()) is False


def test_aims_report_requires_aware_ordered_period(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    with _seed_aims_ledger(tmp_path) as ledger:
        with pytest.raises(ValueError, match="timezone-aware"):
            build_aims_report(ledger, period_start=datetime(2026, 1, 1), period_end=now)
        with pytest.raises(ValueError, match="precede"):
            build_aims_report(ledger, period_start=now, period_end=now - timedelta(minutes=1))


async def _router_client(tmp_path: Path, **router_kwargs: object):
    import httpx
    from fastapi import FastAPI

    from aegis.auth.principal import Principal, Role
    from aegis.auth.scopes import SCOPE_AUDIT_EXPORT, SCOPE_AUDIT_READ
    from aegis.proxy.audit_api import build_audit_router

    async def auth() -> Principal:
        return Principal(
            subject="exporter",
            tenant_id="tenant-a",
            roles=frozenset({Role.ADMIN}),
            scopes=frozenset({SCOPE_AUDIT_READ, SCOPE_AUDIT_EXPORT}),
            auth_method="test",
        )

    ledger = _ledger(tmp_path)
    _commit_full(ledger, "a-1")
    ledger.commit_forensic(
        state_id="b-1", request_bytes=b"{}", tenant_id="tenant-b", model="model-v1"
    )
    ledger.commit_rejection(
        request_bytes=b"{}",
        rejection_code=403,
        reason_category="policy",
        tenant_id="tenant-a",
    )
    app = FastAPI()
    app.include_router(build_audit_router(ledger, auth, **router_kwargs), prefix="/v1/audit")
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
    return ledger, client


@pytest.mark.asyncio
async def test_article12_endpoint_filters_tenant_and_returns_events(tmp_path: Path) -> None:
    import httpx
    from fastapi import FastAPI

    from aegis.auth.principal import Principal, Role
    from aegis.auth.scopes import SCOPE_AUDIT_EXPORT
    from aegis.proxy.audit_api import build_audit_router

    async def auth() -> Principal:
        return Principal(
            subject="exporter",
            tenant_id="tenant-a",
            roles=frozenset({Role.ADMIN}),
            scopes=frozenset({SCOPE_AUDIT_EXPORT}),
            auth_method="test",
        )

    now = datetime.now(UTC)
    with _ledger(tmp_path) as ledger:
        _commit_full(ledger, "a-1")
        ledger.commit_forensic(
            state_id="b-1", request_bytes=b"{}", tenant_id="tenant-b", model="model-v1"
        )
        app = FastAPI()
        app.include_router(build_audit_router(ledger, auth), prefix="/v1/audit")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.post(
                "/v1/audit/forensics/article12",
                json={
                    "start_time": (now - timedelta(minutes=5)).isoformat(),
                    "end_time": (now + timedelta(minutes=5)).isoformat(),
                    "operator": "Exporter",
                    "acquisition_reason": "Article 12 export",
                    "tenant_id": "tenant-a",
                },
            )
    assert response.status_code == 200, response.text
    events = response.json()
    assert [event["event_id"] for event in events] == ["a-1"]
    assert events[0]["model_provider"] == "Acme AI"


@pytest.mark.asyncio
async def test_aims_endpoint_signs_report_and_filters(tmp_path: Path) -> None:

    ledger, client = await _router_client(tmp_path, bundle_signing_key=SEED)
    now = datetime.now(UTC)
    try:
        async with client:
            response = await client.post(
                "/v1/audit/reports/aims",
                json={
                    "start_time": (now - timedelta(minutes=5)).isoformat(),
                    "end_time": (now + timedelta(minutes=5)).isoformat(),
                    "operator": "Auditor",
                    "tenant_id": "tenant-a",
                    "policy_waf_changes": [{"policy": "waf-v2"}],
                },
            )
    finally:
        ledger.close()
    assert response.status_code == 200, response.text
    assert response.headers["x-aegis-report-signed"] == "true"
    report = response.json()
    assert report["scope"]["total_events"] == 2
    assert report["metrics"]["rejected_events"] == 1
    assert report["scope"]["tenants"] == ["tenant-a"]
    assert verify_aims_report(report, _public_hex()) is True


@pytest.mark.asyncio
async def test_aims_endpoint_refuses_unsigned_in_strict_mode(tmp_path: Path) -> None:
    ledger, client = await _router_client(tmp_path, require_signed_bundle=True)
    now = datetime.now(UTC)
    try:
        async with client:
            response = await client.post(
                "/v1/audit/reports/aims",
                json={
                    "start_time": (now - timedelta(minutes=5)).isoformat(),
                    "end_time": (now + timedelta(minutes=5)).isoformat(),
                    "operator": "Auditor",
                },
            )
    finally:
        ledger.close()
    assert response.status_code == 503
    assert "AEGIS_FORENSIC_BUNDLE_SIGNING_KEY" in response.json()["detail"]
