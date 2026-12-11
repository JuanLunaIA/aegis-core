"""Real detached Ed25519 and ML-DSA-65 verification through the SDK CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis_sdk.cli import main
from aegis_sdk.detached import DetachedInputError, load_detached_public_key, verify_detached

FIXTURES = Path(__file__).parent / "fixtures" / "detached"


@pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
def test_genuine_detached_signatures_verify(algorithm: str) -> None:
    public_key = load_detached_public_key(
        (FIXTURES / f"{algorithm}-public.hex").read_bytes(), algorithm
    )
    signature = (FIXTURES / f"{algorithm}.sig").read_bytes()
    message = (FIXTURES / "message.bin").read_bytes()
    assert verify_detached(message, signature, public_key, algorithm) is True
    assert verify_detached(message + b"altered", signature, public_key, algorithm) is False
    altered = bytearray(signature)
    altered[-1] ^= 1
    assert verify_detached(message, bytes(altered), public_key, algorithm) is False


def test_key_and_signature_sizes_are_enforced() -> None:
    with pytest.raises(DetachedInputError, match="ML-DSA-65 public key"):
        load_detached_public_key(b"short", "ml-dsa-65")
    with pytest.raises(DetachedInputError, match="unsupported algorithm"):
        load_detached_public_key(b"short", "rsa")
    public_key = load_detached_public_key(
        (FIXTURES / "ml-dsa-65-public.hex").read_bytes(), "ml-dsa-65"
    )
    with pytest.raises(DetachedInputError, match="3309-byte"):
        verify_detached(b"message", b"short", public_key, "ml-dsa-65")


@pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
def test_cli_verifies_detached_signature(
    algorithm: str, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main(
        [
            "verify",
            "--detached-signature",
            str(FIXTURES / f"{algorithm}.sig"),
            "--message",
            str(FIXTURES / "message.bin"),
            "--algorithm",
            algorithm,
            "--public-key",
            str(FIXTURES / f"{algorithm}-public.hex"),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0, captured.err
    report = json.loads(captured.out)
    assert report["result"] == "verified"
    assert report["algorithm"] == algorithm


def test_cli_rejects_a_tampered_detached_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    altered = tmp_path / "altered.bin"
    altered.write_bytes((FIXTURES / "message.bin").read_bytes() + b"tampered")
    exit_code = main(
        [
            "verify",
            "--detached-signature",
            str(FIXTURES / "ed25519.sig"),
            "--message",
            str(altered),
            "--algorithm",
            "ed25519",
            "--public-key",
            str(FIXTURES / "ed25519-public.hex"),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1, captured.err
    assert json.loads(captured.out)["result"] == "failed"
