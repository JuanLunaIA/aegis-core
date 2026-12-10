# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""FIPS backend identity and secret-hygiene checks for ML-KEM."""

from __future__ import annotations

import runpy

import pytest
from kyber_py.ml_kem import ML_KEM_1024

from aegis.core import mlkem_session
from aegis.core.mlkem_session import HAS_MLKEM, MLKEMSessionBootstrap

pytestmark = pytest.mark.skipif(not HAS_MLKEM, reason="kyber-py not installed")


def test_backend_is_fips_ml_kem_1024_not_legacy_kyber() -> None:
    assert mlkem_session._ML_KEM_1024 is ML_KEM_1024


def test_self_test_never_prints_shared_secret_material(capsys: pytest.CaptureFixture[str]) -> None:
    _, shared_secret, _ = MLKEMSessionBootstrap.full_exchange()
    secret_prefix = shared_secret[:8].hex()

    runpy.run_path(str(mlkem_session.__file__), run_name="__main__")
    output = capsys.readouterr().out

    assert secret_prefix not in output
    assert "shared_secret[:8]" not in output
    assert "ML-KEM-1024 self-test PASSED" in output
