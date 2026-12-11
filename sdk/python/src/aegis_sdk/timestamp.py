# Copyright (c) 2026 Juan Luna.
# SPDX-License-Identifier: Apache-2.0
"""Offline RFC 3161 verification through the host OpenSSL implementation."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path


class TimestampInputError(ValueError):
    """Timestamp evidence or trust-policy input is unusable."""


def verify_timestamp(
    request_der: bytes,
    response_der: bytes,
    *,
    ca_file: Path,
    untrusted_file: Path | None = None,
    timeout: float = 10.0,
    openssl_binary: str | None = None,
) -> bool | None:
    """Verify response binding and CMS trust; None means OpenSSL is unavailable."""
    if not request_der or len(request_der) > 4096:
        raise TimestampInputError("timestamp request must contain 1..4096 bytes")
    if not response_der or len(response_der) > 1024 * 1024:
        raise TimestampInputError("timestamp response must contain 1..1048576 bytes")
    if not ca_file.is_file():
        raise TimestampInputError(f"timestamp CA file does not exist: {ca_file}")
    if untrusted_file is not None and not untrusted_file.is_file():
        raise TimestampInputError(f"timestamp untrusted file does not exist: {untrusted_file}")
    if timeout <= 0:
        raise TimestampInputError("timestamp verification timeout must be positive")
    executable = openssl_binary or shutil.which("openssl")
    if executable is None:
        return None

    with tempfile.TemporaryDirectory(prefix="aegis-sdk-rfc3161-") as directory:
        request_path = Path(directory) / "request.tsq"
        response_path = Path(directory) / "response.tsr"
        request_path.write_bytes(request_der)
        response_path.write_bytes(response_der)
        command = [
            executable,
            "ts",
            "-verify",
            "-queryfile",
            str(request_path),
            "-in",
            str(response_path),
            "-CAfile",
            str(ca_file),
        ]
        if untrusted_file is not None:
            command.extend(("-untrusted", str(untrusted_file)))
        try:
            completed = subprocess.run(  # noqa: S603  # fixed OpenSSL argv, never a shell
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
    return completed.returncode == 0
