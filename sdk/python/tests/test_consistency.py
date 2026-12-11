"""SDK-only verification of core-generated portable consistency proofs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_sdk.cli import main
from aegis_sdk.consistency import ConsistencyProof, verify_consistency
from aegis_sdk.proof import AegisProofError, ProofStep

FIXTURES = Path(__file__).parent / "fixtures"


def _document(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.mark.parametrize("name", ["consistency-v1.json", "consistency-v2.json"])
def test_genuine_core_proofs_verify_and_roundtrip(name: str) -> None:
    document = _document(name)
    proof = ConsistencyProof.from_mapping(document)
    assert verify_consistency(proof, proof.old_root, proof.new_root)
    assert proof.to_mapping() == document


def test_tampered_path_and_untrusted_roots_fail() -> None:
    document = _document("consistency-v2.json")
    proof = ConsistencyProof.from_mapping(document)
    assert not verify_consistency(proof, "0" * 64, proof.new_root)
    assert not verify_consistency(proof, proof.old_root, "0" * 64)
    paths = list(proof.paths)
    index = next(i for i, path in enumerate(paths) if path)
    path = list(paths[index])
    path[0] = ProofStep(path[0].sibling_hash, "L" if path[0].direction == "R" else "R")
    paths[index] = tuple(path)
    document["paths"] = [
        [{"sibling_hash": step.sibling_hash, "direction": step.direction} for step in item]
        for item in paths
    ]
    tampered = ConsistencyProof.from_mapping(document)
    assert not verify_consistency(tampered, tampered.old_root, tampered.new_root)


def test_malformed_counts_are_rejected() -> None:
    document = _document("consistency-v1.json")
    document["old_count"] = True
    with pytest.raises(AegisProofError, match="old_count"):
        ConsistencyProof.from_mapping(document)


def test_cli_verifies_consistency_offline(capsys: pytest.CaptureFixture[str]) -> None:
    document = _document("consistency-v2.json")
    path = FIXTURES / "consistency-v2.json"
    exit_code = main(
        [
            "verify",
            "--consistency",
            str(path),
            "--old-root",
            document["old_root"],
            "--trusted-root",
            document["new_root"],
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0, captured.err
    assert json.loads(captured.out)["result"] == "verified"


def test_cli_rejects_an_untrusted_new_root(capsys: pytest.CaptureFixture[str]) -> None:
    document = _document("consistency-v1.json")
    path = FIXTURES / "consistency-v1.json"
    exit_code = main(
        [
            "verify",
            "--consistency",
            str(path),
            "--old-root",
            document["old_root"],
            "--trusted-root",
            "0" * 64,
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1, captured.err
    assert json.loads(captured.out)["result"] == "failed"
