#!/usr/bin/env python3
"""Regenerate SDK-only portable MMR consistency fixtures from the core."""

from __future__ import annotations

import json
from pathlib import Path

from aegis.core.mmr import HASH_SCHEME_V1, HASH_SCHEME_V2, MerkleMountainRange

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sdk" / "python" / "tests" / "fixtures"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, scheme in (("v1", HASH_SCHEME_V1), ("v2", HASH_SCHEME_V2)):
        tree = MerkleMountainRange(hash_scheme=scheme)
        roots = ["0" * 64]
        for index in range(19):
            roots.append(tree.add_leaf(f"sdk-consistency-leaf-{index}".encode()))
        proof = tree.get_portable_consistency_proof(roots[7], 7)
        target = OUT / f"consistency-{name}.json"
        target.write_text(json.dumps(proof.to_dict(), indent=2, sort_keys=True) + "\n")
        print(target.relative_to(ROOT))


if __name__ == "__main__":
    main()
