"""Aegis Capture selective proofs, independently verified in Python."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aegis_sdk.capture import verify_selective
from aegis_sdk.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "capture-selective.json"


def _bundle() -> dict:
    return json.loads(FIXTURE.read_text())


def _roots(bundle: dict) -> dict[str, str]:
    return {
        "trusted_root": bundle["ledger"]["merkleRoot"],
        "trusted_coverage_root": bundle["ledger"]["coverageMerkleRoot"],
    }


def test_genuine_selective_proof_verifies_with_external_roots() -> None:
    bundle = _bundle()
    result = verify_selective(bundle, **_roots(bundle))
    assert result["ok"] is True
    assert result["trust"] == "verified"
    assert (result["records"], result["coverage"]) == (2, 1)


def test_internal_consistency_without_external_roots_is_not_authenticated() -> None:
    result = verify_selective(_bundle())
    assert result["ok"] is True
    assert result["trust"] == "missing"


@pytest.mark.parametrize("field", ["text", "chainHash", "payloadHash"])
def test_record_tampering_fails(field: str) -> None:
    bundle = _bundle()
    bundle["records"][0]["record"][field] = "0" * 64 if field != "text" else "altered"
    result = verify_selective(bundle, **_roots(bundle))
    assert result["ok"] is False


def test_coverage_tampering_duplicate_indices_and_wrong_roots_fail() -> None:
    bundle = _bundle()
    bundle["coverage"][0]["event"]["kind"] = "tick"
    assert verify_selective(bundle, **_roots(bundle))["ok"] is False

    duplicate = _bundle()
    duplicate["records"].append(copy.deepcopy(duplicate["records"][0]))
    assert verify_selective(duplicate, **_roots(duplicate))["ok"] is False

    bundle = _bundle()
    roots = _roots(bundle)
    roots["trusted_root"] = "0" * 64
    result = verify_selective(bundle, **roots)
    assert result["ok"] is False
    assert result["trust"] == "mismatch"


def test_cli_requires_external_roots_for_verified(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["verify", "--selective", str(FIXTURE), "--json"])
    captured = capsys.readouterr()
    assert exit_code == 3, captured.err
    assert json.loads(captured.out)["result"] == "incomplete"


def test_cli_verifies_and_rejects_selective(capsys: pytest.CaptureFixture[str]) -> None:
    bundle = _bundle()
    roots = _roots(bundle)
    args = ["verify", "--selective", str(FIXTURE), "--json"]
    for name, value in roots.items():
        args.extend((f"--{name.replace('_', '-')}", value))
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["result"] == "verified"

    wrong = args.copy()
    wrong[wrong.index("--trusted-root") + 1] = "0" * 64
    assert main(wrong) == 1
    assert json.loads(capsys.readouterr().out)["result"] == "failed"
