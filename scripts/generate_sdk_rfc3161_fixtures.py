#!/usr/bin/env python3
"""Generate a real local RFC 3161 exchange; private keys stay temporary."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sdk" / "python" / "tests" / "fixtures" / "rfc3161"


def run(*args: str, cwd: Path) -> None:
    completed = subprocess.run(  # noqa: S603  # fixed generator argv, never a shell
        args, cwd=cwd, check=False, capture_output=True
    )
    if completed.returncode:
        raise RuntimeError(f"{' '.join(args)}: {completed.stderr.decode(errors='replace')}")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-tsa-fixture-") as raw:
        work = Path(raw)
        message = work / "message.bin"
        message.write_bytes(b"Aegis RFC 3161 fixture\x00\n")
        run(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "3650",
            "-subj",
            "/CN=Aegis Test CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            cwd=work,
        )
        run(
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Aegis Test TSA",
            "-keyout",
            "tsa.key",
            "-out",
            "tsa.csr",
            cwd=work,
        )
        (work / "tsa.ext").write_text("extendedKeyUsage=critical,timeStamping\n")
        run(
            "openssl",
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "3650",
            "-extfile",
            "tsa.ext",
            "-out",
            "tsa.pem",
            cwd=work,
        )
        (work / "serial").write_text("01\n")
        (work / "tsa.cnf").write_text(
            f"[tsa]\ndefault_tsa=tsa_config1\n[tsa_config1]\nserial={work / 'serial'}\ndefault_md=sha256\ness_cert_id_alg=sha256\ndefault_policy=1.2.3.4.1\nother_policies=1.2.3.4.2\ndigests=sha256\n"
        )
        run(
            "openssl",
            "ts",
            "-query",
            "-data",
            str(message),
            "-sha256",
            "-cert",
            "-out",
            "request.tsq",
            cwd=work,
        )
        run(
            "openssl",
            "ts",
            "-reply",
            "-config",
            "tsa.cnf",
            "-queryfile",
            "request.tsq",
            "-signer",
            "tsa.pem",
            "-inkey",
            "tsa.key",
            "-chain",
            "ca.pem",
            "-out",
            "response.tsr",
            cwd=work,
        )
        (work / "other.bin").write_bytes(b"different message")
        run(
            "openssl",
            "ts",
            "-query",
            "-data",
            "other.bin",
            "-sha256",
            "-cert",
            "-out",
            "other-request.tsq",
            cwd=work,
        )
        for name in ("ca.pem", "request.tsq", "other-request.tsq", "response.tsr", "message.bin"):
            target = OUT / ("ca.crt" if name == "ca.pem" else name)
            target.write_bytes((work / name).read_bytes())
            print(f"{target.relative_to(ROOT)} {target.stat().st_size} bytes")


if __name__ == "__main__":
    main()
