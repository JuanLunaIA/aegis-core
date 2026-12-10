# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Release identities cannot collide with third-party registry packages."""

from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path

import aegis

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_VERSION = "6.0.0"


def _declared_version(path: Path) -> str:
    """Read the SDK version without requiring an installed SDK in the core venv."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if any(
            isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets
        ):
            assert isinstance(node.value, ast.Constant)
            assert isinstance(node.value.value, str)
            return node.value.value
    raise AssertionError(f"__version__ is not declared in {path}")


def _toml(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_gateway_distribution_uses_owned_name_and_new_major() -> None:
    project = _toml(ROOT / "pyproject.toml")["project"]
    assert project["name"] == "aegis-latent-core"
    assert project["version"] == EXPECTED_VERSION
    assert aegis.__version__ == EXPECTED_VERSION


def test_python_sdk_distribution_uses_owned_name_and_new_major() -> None:
    project = _toml(ROOT / "sdk/python/pyproject.toml")["project"]
    assert project["name"] == "aegis-latent-sdk"
    assert project["version"] == EXPECTED_VERSION
    assert project["scripts"]["aegis-sdk"] == "aegis_sdk.cli:main"
    assert _declared_version(ROOT / "sdk/python/src/aegis_sdk/__init__.py") == EXPECTED_VERSION


def test_typescript_sdk_and_lockfile_use_owned_name_and_new_major() -> None:
    package = _json(ROOT / "sdk/typescript/package.json")
    lock = _json(ROOT / "sdk/typescript/package-lock.json")
    assert package["name"] == "aegis-latent-sdk"
    assert package["version"] == EXPECTED_VERSION
    assert lock["name"] == package["name"]
    assert lock["version"] == package["version"]
    assert lock["packages"][""]["name"] == package["name"]
    assert lock["packages"][""]["version"] == package["version"]


def test_rust_extension_uses_the_same_release_version() -> None:
    cargo = _toml(ROOT / "aegis_rust_v2/Cargo.toml")["package"]
    maturin = _toml(ROOT / "aegis_rust_v2/pyproject.toml")["project"]
    lock = _toml(ROOT / "aegis_rust_v2/Cargo.lock")
    assert cargo["name"] == "aegis_rust"
    assert cargo["version"] == EXPECTED_VERSION
    assert maturin["version"] == EXPECTED_VERSION
    root_package = next(package for package in lock["package"] if package["name"] == "aegis_rust")
    assert root_package["version"] == EXPECTED_VERSION


def test_container_image_tags_match_the_release() -> None:
    values = (ROOT / "deploy/helm/values.yaml").read_text(encoding="utf-8")
    crd = (ROOT / "deploy/k8s/aegis-operator/crd.yaml").read_text(encoding="utf-8")
    assert f'tag: "{EXPECTED_VERSION}"' in values
    assert f"ghcr.io/juanlunaia/aegis-core:{EXPECTED_VERSION}" in crd


def test_optional_extras_reference_the_new_distribution_names() -> None:
    gateway = _toml(ROOT / "pyproject.toml")["project"]
    sdk = _toml(ROOT / "sdk/python/pyproject.toml")["project"]
    assert gateway["optional-dependencies"]["storage-all"] == [
        "aegis-latent-core[storage-sqlite,storage-postgres,storage-dynamodb,storage-s3]"
    ]
    assert gateway["optional-dependencies"]["all"] == [
        "aegis-latent-core[storage-all,vault,oidc,gpu,metrics,otel,pqc]"
    ]
    assert sdk["optional-dependencies"]["all"] == ["aegis-latent-sdk[openai,anthropic,verify]"]
