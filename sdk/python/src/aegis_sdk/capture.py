# Copyright (c) 2026 Juan Luna.
# SPDX-License-Identifier: Apache-2.0
"""Offline verification of Aegis Capture ``aegis-selective/v1`` disclosures."""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from collections.abc import Callable
from typing import Any

_RECORD_FIELDS = (
    "ts",
    "host",
    "url",
    "session",
    "role",
    "text",
    "adapter",
    "confidence",
    "late",
    "gapSeq",
)
_COVERAGE_FIELDS = (
    "ts",
    "kind",
    "profile",
    "host",
    "url",
    "session",
    "adapter",
    "domCount",
    "tailHash",
    "note",
    "missedMin",
    "cause",
    "gapOf",
    "removed",
    "consentHash",
)
_D_LEAF = "aegis:leaf:v1\n"
_D_NODE = "aegis:node:v1\n"
_D_COVERAGE = "aegis:cov:v1\n"


class CaptureProofError(ValueError):
    """A selective disclosure is malformed or cryptographically inconsistent."""


def _canonical(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CaptureProofError("non-finite number")
        if value.is_integer() and abs(value) <= 2**53:
            return str(int(value))
        return json.dumps(value, allow_nan=False, separators=(",", ":"))
    if isinstance(value, str):
        return json.dumps(unicodedata.normalize("NFC", value), ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value):
            if not isinstance(key, str):
                raise CaptureProofError("non-string object key")
            parts.append(json.dumps(key, ensure_ascii=False) + ":" + _canonical(value[key]))
        return "{" + ",".join(parts) + "}"
    raise CaptureProofError(f"unsupported canonical type: {type(value).__name__}")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record_seal(record: dict[str, Any]) -> tuple[str, str]:
    payload = {"v": 1, **{key: record.get(key) for key in _RECORD_FIELDS}}
    payload_hash = _sha(_canonical(payload))
    chain = _sha(
        _D_LEAF
        + _canonical(
            {
                "payloadHash": payload_hash,
                "prevHash": record.get("prevHash"),
            }
        )
    )
    return payload_hash, chain


def _coverage_seal(event: dict[str, Any]) -> tuple[str, str]:
    payload = {"v": 1, **{key: event.get(key) for key in _COVERAGE_FIELDS}}
    payload_hash = _sha(_canonical(payload))
    chain = _sha(_D_COVERAGE + _canonical({"p": payload_hash, "prevHash": event.get("prevHash")}))
    return payload_hash, chain


def _valid_hash(value: object) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def _verify_entry(
    value: object,
    seal: Callable[[dict[str, Any]], tuple[str, str]],
    proof: object,
    expected_root: object,
) -> bool:
    if not isinstance(value, dict) or not isinstance(proof, dict):
        return False
    if proof.get("root") != expected_root or not _valid_hash(expected_root):
        return False
    payload_hash, chain_hash = seal(value)
    if value.get("payloadHash") != payload_hash or value.get("chainHash") != chain_hash:
        return False
    path = proof.get("path")
    if not isinstance(path, list) or not _valid_hash(chain_hash):
        return False
    accumulator = _sha(_D_LEAF + chain_hash)
    for step in path:
        if not isinstance(step, dict) or not _valid_hash(step.get("hash")):
            return False
        if not isinstance(step.get("left"), bool):
            return False
        if step["left"]:
            accumulator = _sha(_D_NODE + step["hash"] + accumulator)
        else:
            accumulator = _sha(_D_NODE + accumulator + step["hash"])
    return accumulator == expected_root


def _indices(entries: object, value_key: str, count: object) -> bool:
    if not isinstance(entries, list) or not isinstance(count, int) or isinstance(count, bool):
        return False
    indices = [entry.get("index") if isinstance(entry, dict) else None for entry in entries]
    return (
        all(
            isinstance(index, int) and not isinstance(index, bool) and 0 <= index < count
            for index in indices
        )
        and len(set(indices)) == len(indices)
        and all(isinstance(entry.get(value_key), dict) for entry in entries)
    )


def _receipt_matches(bundle: dict[str, Any]) -> bool:
    ledger = bundle["ledger"]
    for receipt in bundle.get("receipts", []):
        if (
            isinstance(receipt, dict)
            and receipt.get("profile") == bundle.get("profile")
            and receipt.get("count") == ledger.get("count")
            and receipt.get("head") == ledger.get("head")
            and receipt.get("merkleRoot") == ledger.get("merkleRoot")
            and receipt.get("coverageHead") == ledger.get("coverageHead")
            and receipt.get("coverageCount") == ledger.get("coverageCount")
        ):
            return True
    return False


def verify_selective(
    bundle: dict[str, Any],
    *,
    trusted_root: str | None = None,
    trusted_coverage_root: str | None = None,
) -> dict[str, Any]:
    """Verify disclosed entries; external roots are required for ``verified`` trust."""
    try:
        if not isinstance(bundle, dict) or bundle.get("format") != "aegis-selective/v1":
            raise CaptureProofError("invalid selective format")
        ledger = bundle.get("ledger")
        if not isinstance(ledger, dict):
            raise CaptureProofError("missing selective ledger metadata")
        records = bundle.get("records")
        coverage = bundle.get("coverage")
        if not isinstance(records, list) or not isinstance(coverage, list):
            raise CaptureProofError("selective records and coverage must be arrays")
        if not _indices(records, "record", ledger.get("count")):
            raise CaptureProofError("invalid record indices")
        if not _indices(coverage, "event", ledger.get("coverageCount")):
            raise CaptureProofError("invalid coverage indices")
        if not records and not coverage:
            raise CaptureProofError("selective proof contains no entries")
        for entry in records:
            if not _verify_entry(
                entry["record"], _record_seal, entry.get("proof"), ledger.get("merkleRoot")
            ):
                raise CaptureProofError(f"invalid record proof at index {entry['index']}")
        for entry in coverage:
            if not _verify_entry(
                entry["event"], _coverage_seal, entry.get("proof"), ledger.get("coverageMerkleRoot")
            ):
                raise CaptureProofError(f"invalid coverage proof at index {entry['index']}")
        trust = "verified"
        if trusted_root is None or (coverage and trusted_coverage_root is None):
            trust = "missing"
        elif trusted_root != ledger.get("merkleRoot") or (
            coverage and trusted_coverage_root != ledger.get("coverageMerkleRoot")
        ):
            trust = "mismatch"
            raise CaptureProofError("external selective root mismatch")
        return {
            "ok": True,
            "trust": trust,
            "records": len(records),
            "coverage": len(coverage),
            "receiptMatched": _receipt_matches(bundle),
        }
    except (CaptureProofError, KeyError, TypeError, ValueError) as exc:
        return {
            "ok": False,
            "trust": locals().get("trust", "mismatch"),
            "reason": str(exc),
            "records": 0,
            "coverage": 0,
            "receiptMatched": False,
        }
