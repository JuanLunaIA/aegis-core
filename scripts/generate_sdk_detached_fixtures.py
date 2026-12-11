#!/usr/bin/env python3
"""Generate real detached Ed25519 and ML-DSA-65 SDK verification fixtures."""

from __future__ import annotations

from pathlib import Path

import aegis_rust
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sdk" / "python" / "tests" / "fixtures" / "detached"
MESSAGE = b"Aegis detached signature fixture\x00with binary boundary\n"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "message.bin").write_bytes(MESSAGE)

    ed = Ed25519PrivateKey.generate()
    (OUT / "ed25519-public.hex").write_text(ed.public_key().public_bytes_raw().hex() + "\n")
    (OUT / "ed25519.sig").write_bytes(ed.sign(MESSAGE))

    signer = aegis_rust.generate_pqc_keypair()
    (OUT / "ml-dsa-65-public.hex").write_text(bytes(signer.public_key).hex() + "\n")
    (OUT / "ml-dsa-65.sig").write_bytes(signer.sign(MESSAGE))
    for path in sorted(OUT.iterdir()):
        print(f"{path.relative_to(ROOT)} {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
