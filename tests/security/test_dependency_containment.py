# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Supply-chain containment properties, asserted against the manifests.

Each test here pins a boundary that is easy to cross by accident and hard to
notice afterwards, because crossing it produces a working build:

- An evidence gateway that grows a hard dependency on a machine-learning stack
  inherits every ``pickle.loads`` and ``exec`` in it, and the install still
  succeeds.
- A dev-server convenience that downloads an unsigned binary and interpolates
  a hostname into a shell is harmless while nothing enables it, and the flag
  that enables it is one word long.
- A test runner with a path-traversal defect keeps running tests perfectly.

The manifests are the subject under test, so these run without a network and
without installing anything.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

#: Heavy inference stacks. Each carries deserialization or remote-code
#: primitives that have no business on an evidence path, and each is available
#: through an explicit extra for deployments that genuinely want it.
ML_DISTRIBUTIONS = frozenset({"torch", "transformers", "vllm", "sentencepiece", "tokenizers"})

#: `@vitest/mocker` registered a redirect mock's target without checking it
#: against the dev server's file-serving allowlist, so a client that could
#: reach Vite's unauthenticated HMR socket could read arbitrary local files.
#: Fixed in 4.1.11 (and 5.0.0-rc.2).
VITEST_FIXED_VERSION = (4, 1, 11)
VITEST_ADVISORY = "GHSA-82fw-gwwq-j7x9 / CVE-2026-84373"

JS_PROJECTS = ("sdk/typescript", "dashboard")


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _pyproject() -> dict[str, object]:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        data: dict[str, object] = tomllib.load(handle)
    return data


def _requirement_names(specs: object) -> set[str]:
    if not isinstance(specs, list):
        return set()
    names: set[str] = set()
    for spec in specs:
        match = re.match(r"^\s*([A-Za-z0-9._-]+)", str(spec))
        if match:
            names.add(_normalise(match.group(1)))
    return names


class TestTheMlStackStaysOutOfTheCore:
    def test_no_ml_distribution_is_a_core_runtime_dependency(self) -> None:
        project = _pyproject().get("project", {})
        assert isinstance(project, dict)
        core = _requirement_names(project.get("dependencies"))
        offenders = sorted(core & ML_DISTRIBUTIONS)
        assert not offenders, (
            f"{offenders} became hard dependencies of the gateway. They belong in "
            "an optional extra: installing the evidence gateway must not pull an "
            "inference stack, and torch alone reaches pickle.loads and exec."
        )

    def test_no_ml_distribution_is_pinned_in_the_runtime_lock(self) -> None:
        """The lock is what a released image installs; the extras are not in it."""

        locked: set[str] = set()
        for line in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines():
            match = re.match(r"^([A-Za-z0-9._-]+)==", line.strip())
            if match:
                locked.add(_normalise(match.group(1)))
        offenders = sorted(locked & ML_DISTRIBUTIONS)
        assert not offenders, f"{offenders} are pinned in requirements.lock"

    def test_the_ml_extras_still_exist_for_deployments_that_want_them(self) -> None:
        """Containment must not be mistaken for removal."""

        project = _pyproject().get("project", {})
        assert isinstance(project, dict)
        extras = project.get("optional-dependencies", {})
        assert isinstance(extras, dict)
        declared: set[str] = set()
        for group in extras.values():
            declared |= _requirement_names(group)
        assert "torch" in declared, "the gpu/hf/vllm extras should still offer torch"






