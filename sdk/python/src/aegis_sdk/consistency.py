# Copyright (c) 2026 Juan Luna.
# SPDX-License-Identifier: Apache-2.0
"""Stateless verification of Aegis append-only MMR consistency proofs."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from aegis_sdk.proof import (
    MMR_ALGORITHM_V1,
    MMR_ALGORITHM_V2,
    AegisProofError,
    Peak,
    ProofStep,
    _require_int,
    _require_string,
    _v2_bagged_root,
    _v2_node_hash,
    _valid_hash,
)

MMR_CONSISTENCY_VERSION_V1 = "aegis-mmr-consistency-v1"
_FIELDS = {
    "version",
    "algorithm",
    "old_count",
    "new_count",
    "old_root",
    "new_root",
    "old_peaks",
    "new_peaks",
    "paths",
}


@dataclass(frozen=True)
class ConsistencyProof:
    version: str
    algorithm: str
    old_count: int
    new_count: int
    old_root: str
    new_root: str
    old_peaks: tuple[Peak, ...]
    new_peaks: tuple[Peak, ...]
    paths: tuple[tuple[ProofStep, ...], ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ConsistencyProof:
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise AegisProofError("proof fields do not match the MMR consistency schema")
        for name in ("old_count", "new_count"):
            if not isinstance(value[name], int) or isinstance(value[name], bool):
                raise AegisProofError(f"{name} must be an integer")
        try:
            old_peaks = _peaks(value["old_peaks"])
            new_peaks = _peaks(value["new_peaks"])
            paths = _paths(value["paths"])
            return cls(
                version=_require_string(value, "version"),
                algorithm=_require_string(value, "algorithm"),
                old_count=value["old_count"],
                new_count=value["new_count"],
                old_root=_require_string(value, "old_root"),
                new_root=_require_string(value, "new_root"),
                old_peaks=old_peaks,
                new_peaks=new_peaks,
                paths=paths,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise AegisProofError("invalid MMR consistency proof field types") from exc

    def to_mapping(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "old_count": self.old_count,
            "new_count": self.new_count,
            "old_root": self.old_root,
            "new_root": self.new_root,
            "old_peaks": [asdict(peak) for peak in self.old_peaks],
            "new_peaks": [asdict(peak) for peak in self.new_peaks],
            "paths": [[asdict(step) for step in path] for path in self.paths],
        }


def _peaks(value: object) -> tuple[Peak, ...]:
    if not isinstance(value, list):
        raise TypeError("peaks must be an array")
    return tuple(
        Peak(height=_require_int(item, "height"), hash=_require_string(item, "hash"))
        for item in value
    )


def _paths(value: object) -> tuple[tuple[ProofStep, ...], ...]:
    if not isinstance(value, list):
        raise TypeError("paths must be an array")
    result = []
    for path in value:
        if not isinstance(path, list):
            raise TypeError("each consistency path must be an array")
        result.append(
            tuple(
                ProofStep(
                    sibling_hash=_require_string(step, "sibling_hash"),
                    direction=_require_string(step, "direction"),
                )
                for step in path
            )
        )
    return tuple(result)


def _heights(count: int) -> list[int]:
    return [bit for bit in range(count.bit_length() - 1, -1, -1) if count & (1 << bit)]


def _root(hashes: Sequence[str], v2: bool) -> str:
    if not hashes:
        return "0" * 64
    if v2:
        return _v2_bagged_root(list(hashes))
    return hashlib.sha256("".join(hashes).encode("ascii")).hexdigest()


def _node(left: str, right: str, v2: bool) -> str:
    if v2:
        return _v2_node_hash(left, right)
    return hashlib.sha256((left + right).encode("ascii")).hexdigest()


def verify_consistency(
    proof: ConsistencyProof, trusted_old_root: str, trusted_new_root: str
) -> bool:
    """Return True only when both trusted roots and every prefix path verify."""
    try:
        return _verify_document(proof, trusted_old_root, trusted_new_root)
    except (IndexError, KeyError, TypeError, ValueError):
        return False


def _verify_document(proof: ConsistencyProof, trusted_old_root: str, trusted_new_root: str) -> bool:
    if proof.version != MMR_CONSISTENCY_VERSION_V1:
        return False
    if proof.algorithm not in {MMR_ALGORITHM_V1, MMR_ALGORITHM_V2}:
        return False
    v2 = proof.algorithm == MMR_ALGORITHM_V2
    for count in (proof.old_count, proof.new_count):
        if not isinstance(count, int) or isinstance(count, bool):
            return False
    if not 0 <= proof.old_count <= proof.new_count:
        return False
    if not _valid_hash(trusted_old_root) or not _valid_hash(trusted_new_root):
        return False
    if proof.old_root != trusted_old_root or proof.new_root != trusted_new_root:
        return False
    if [peak.height for peak in proof.old_peaks] != _heights(proof.old_count):
        return False
    if [peak.height for peak in proof.new_peaks] != _heights(proof.new_count):
        return False
    if len(proof.paths) != len(proof.old_peaks):
        return False
    if any(not _valid_hash(peak.hash) for peak in (*proof.old_peaks, *proof.new_peaks)):
        return False
    if _root([peak.hash for peak in proof.old_peaks], v2) != trusted_old_root:
        return False
    if _root([peak.hash for peak in proof.new_peaks], v2) != trusted_new_root:
        return False
    return _verify_paths(proof, v2)


def _verify_paths(proof: ConsistencyProof, v2: bool) -> bool:
    old_offset = 0
    new_offset = 0
    new_index = 0
    for old_peak, path in zip(proof.old_peaks, proof.paths, strict=True):
        old_size = 1 << old_peak.height
        while (
            new_index < len(proof.new_peaks)
            and new_offset + (1 << proof.new_peaks[new_index].height) <= old_offset
        ):
            new_offset += 1 << proof.new_peaks[new_index].height
            new_index += 1
        if new_index >= len(proof.new_peaks):
            return False
        new_peak = proof.new_peaks[new_index]
        new_size = 1 << new_peak.height
        if not new_offset <= old_offset or old_offset + old_size > new_offset + new_size:
            return False
        if len(path) != new_peak.height - old_peak.height:
            return False
        current = old_peak.hash
        relative = old_offset - new_offset
        for level, step in enumerate(path, start=old_peak.height):
            if not _valid_hash(step.sibling_hash) or step.direction not in {"L", "R"}:
                return False
            expected = "R" if ((relative >> level) & 1) == 0 else "L"
            if step.direction != expected:
                return False
            left, right = (
                (current, step.sibling_hash)
                if step.direction == "R"
                else (step.sibling_hash, current)
            )
            current = _node(left, right, v2)
        if current != new_peak.hash:
            return False
        old_offset += old_size
    return old_offset == proof.old_count
