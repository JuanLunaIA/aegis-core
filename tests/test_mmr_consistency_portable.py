"""Portable append-only consistency proofs for both MMR hash schemes."""

from __future__ import annotations

from dataclasses import replace

import pytest

from aegis.core.mmr import (
    HASH_SCHEME_V1,
    HASH_SCHEME_V2,
    MerkleMountainRange,
    MMRProofStep,
)


def _tree(scheme: str, count: int = 37) -> tuple[MerkleMountainRange, list[str]]:
    tree = MerkleMountainRange(hash_scheme=scheme)
    roots = ["0" * 64]
    for index in range(count):
        roots.append(tree.add_leaf(f"leaf-{index}".encode()))
    return tree, roots


@pytest.mark.parametrize("scheme", [HASH_SCHEME_V1, HASH_SCHEME_V2])
def test_every_prefix_has_a_real_portable_consistency_proof(scheme: str) -> None:
    tree, roots = _tree(scheme)
    for old_count, old_root in enumerate(roots):
        proof = tree.get_portable_consistency_proof(old_root, old_count)
        assert MerkleMountainRange.verify_portable_consistency(proof, old_root, roots[-1]), (
            scheme,
            old_count,
        )
        decoded = type(proof).from_dict(proof.to_dict())
        assert MerkleMountainRange.verify_portable_consistency(decoded, old_root, roots[-1]), (
            scheme,
            old_count,
            "roundtrip",
        )


@pytest.mark.parametrize("scheme", [HASH_SCHEME_V1, HASH_SCHEME_V2])
def test_power_of_two_boundaries_and_large_prefixes(scheme: str) -> None:
    tree, roots = _tree(scheme, 512)
    for old_count in (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512):
        proof = tree.get_portable_consistency_proof(roots[old_count], old_count)
        assert MerkleMountainRange.verify_portable_consistency(
            proof, roots[old_count], roots[-1]
        ), (scheme, old_count)


@pytest.mark.parametrize("scheme", [HASH_SCHEME_V1, HASH_SCHEME_V2])
def test_consistency_rejects_wrong_roots_and_tampered_paths(scheme: str) -> None:
    tree, roots = _tree(scheme, 19)
    proof = tree.get_portable_consistency_proof(roots[7], 7)
    assert not MerkleMountainRange.verify_portable_consistency(proof, "0" * 64, roots[-1])
    assert not MerkleMountainRange.verify_portable_consistency(proof, roots[7], "0" * 64)
    assert not MerkleMountainRange.verify_portable_consistency(
        replace(proof, old_count=6), roots[7], roots[-1]
    )
    assert not MerkleMountainRange.verify_portable_consistency(
        replace(proof, new_count=20), roots[7], roots[-1]
    )
    paths = list(proof.paths)
    changed = next(index for index, path in enumerate(paths) if path)
    path = list(paths[changed])
    step = path[0]
    path[0] = MMRProofStep(step.sibling_hash, "L" if step.direction == "R" else "R")
    paths[changed] = tuple(path)
    assert not MerkleMountainRange.verify_portable_consistency(
        replace(proof, paths=tuple(paths)), roots[7], roots[-1]
    )


def test_consistency_rejects_malformed_documents_and_prefixes() -> None:
    tree, roots = _tree(HASH_SCHEME_V2, 9)
    proof = tree.get_portable_consistency_proof(roots[5], 5)
    document = proof.to_dict()
    document["old_count"] = True
    with pytest.raises(ValueError, match="old_count"):
        type(proof).from_dict(document)
    with pytest.raises(ValueError, match="out of valid range"):
        tree.get_portable_consistency_proof(roots[5], 10)
    with pytest.raises(ValueError, match="old_root mismatch"):
        tree.get_portable_consistency_proof("0" * 64, 5)
