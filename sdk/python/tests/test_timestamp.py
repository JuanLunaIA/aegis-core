"""RFC 3161 verification against exact requests and an explicit trust root."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_sdk.cli import main
from aegis_sdk.timestamp import verify_timestamp

FIXTURES = Path(__file__).parent / "fixtures" / "rfc3161"


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_genuine_timestamp_verifies_and_tampering_fails() -> None:
    assert (
        verify_timestamp(
            _fixture("request.tsq"), _fixture("response.tsr"), ca_file=FIXTURES / "ca.crt"
        )
        is True
    )
    response = bytearray(_fixture("response.tsr"))
    response[-1] ^= 1
    assert (
        verify_timestamp(_fixture("request.tsq"), bytes(response), ca_file=FIXTURES / "ca.crt")
        is False
    )


def test_a_different_request_is_not_accepted() -> None:
    assert (
        verify_timestamp(
            _fixture("other-request.tsq"), _fixture("response.tsr"), ca_file=FIXTURES / "ca.crt"
        )
        is False
    )


def test_cli_verifies_timestamp(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(
        [
            "verify",
            "--timestamp-request",
            str(FIXTURES / "request.tsq"),
            "--timestamp-response",
            str(FIXTURES / "response.tsr"),
            "--ca-file",
            str(FIXTURES / "ca.crt"),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0, captured.err
    assert json.loads(captured.out)["result"] == "verified"


def test_cli_rejects_tampered_timestamp(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    response = bytearray(_fixture("response.tsr"))
    response[-1] ^= 1
    altered = tmp_path / "altered.tsr"
    altered.write_bytes(response)
    exit_code = main(
        [
            "verify",
            "--timestamp-request",
            str(FIXTURES / "request.tsq"),
            "--timestamp-response",
            str(altered),
            "--ca-file",
            str(FIXTURES / "ca.crt"),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1, captured.err
    assert json.loads(captured.out)["result"] == "failed"
