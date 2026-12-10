# Aegis Core

**Open-source, fail-closed evidence gateway for LLM inference pipelines.** Apache-2.0.

Aegis Core sits between an application and the model provider. For every governed call it commits a
signed, hash-chained evidence record before the response is released, and it can produce a portable
Merkle Mountain Range inclusion proof that a third party verifies offline.

This repository is the standalone gateway. It has no dependency on a hosted control plane or on a
commercial licence.

**Source identity:** `aegis-latent-core` `6.0.0` · Apache-2.0 · Python 3.11+.
The PyPI names `aegis-core` and `aegis-sdk` are owned by unrelated projects.
Use the existing Aegis `aegis-latent-*` distribution names, the Git tag, or a
locally built wheel. Do not infer publication from this source metadata.

## Install

```bash
# Reproducible source install from the release tag
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "git+https://github.com/JuanLunaIA/aegis-core.git@v6.0.0"
python -m pip check

# Or build and install a local wheel
python -m build --wheel
python -m pip install dist/aegis_latent_core-6.0.0-py3-none-any.whl
```

For a hash-pinned checkout, install `requirements.lock` first and then
`pip install --no-deps -e .`; the deployment guide has the exact sequence.

## Deploy

Use the standalone [`deploy/README.md`](deploy/README.md) for the complete
pip, wheel, Docker, Compose and Helm path. The container is built from this
repository as `ghcr.io/juanlunaia/aegis-core:6.0.0`; the legacy
`aegis-latent-core` repository and image are not deployment inputs.

```bash
python -m pip check
aegis-server --help
docker build -f deploy/docker/Dockerfile -t ghcr.io/juanlunaia/aegis-core:6.0.0 .
```


## What it does

- OpenAI-compatible surface: `POST /v1/chat/completions`, `/v1/messages`, `/v1/completions`.
- Signed JSONL WAL with SHA-256 domain-separated MMR (v2), and optional Ed25519 / ML-DSA-65 signing.
- Fail-closed strict mode: no signer, no durable evidence or no distributed limiter means no
  governed response.
- Request policy: WAF, PII redaction, rate limiting, body and stream bounds.
- Bounded SSE streaming with an exact-byte terminal summary committed before the terminal marker.
- Deterministic forensic export (manifest, records, proofs, offline checker).
- Offline verification: the proof binds a disclosed leaf to a root the verifier obtained
  independently.

## What it does not do

- It **detects** tampering; it does not prevent it.
- HMAC signatures are not non-repudiation. Use Ed25519 or ML-DSA-65 and buyer-held keys if you need
  a stronger authenticity story.
- It does not prove that a provider's answer is true, and it does not stop a determined insider who
  controls the host and every copy of the evidence.
- It is not a compliance certification, a legal opinion, or a substitute for a pen test, an HSM, or
  a retention programme. No SOC 2, ISO 27001, HIPAA or FedRAMP claim is made.
- A valid proof establishes inclusion under a trusted root. It does not establish confidentiality,
  identity, time, custody, consensus or external immutability.

## Quickstart — Docker

```bash
git clone https://github.com/JuanLunaIA/aegis-core.git aegis-core
cd aegis-core
cp .env.example .env
# Set at least:
#   AEGIS_BACKEND_URL=https://api.your-provider.example/v1
#   AEGIS_BACKEND_API_KEY=...
#   AEGIS_API_KEYS=...
#   AEGIS_AUDIT_API_KEYS=...
#   AEGIS_SIGNING_KEY=<64 hex characters>
docker compose up -d
curl -sS http://127.0.0.1:8080/health
```

The gateway binds loopback by default. Put a TLS terminator in front of it; do not expose the
plaintext port.

## Quickstart — Python

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
export AEGIS_SECURITY_ENFORCEMENT_MODE=development
export AEGIS_BACKEND_URL=https://api.your-provider.example/v1
export AEGIS_BACKEND_API_KEY=...
export AEGIS_API_KEYS=dev-key
export AEGIS_AUDIT_API_KEYS=audit-key
export AEGIS_SIGNING_KEY=$(openssl rand -hex 32)
aegis
```

`strict` is the production posture. `development` relaxes kernel/auth requirements for local work
and must not be used for a production claim.

## Evidence model

1. The request is governed (auth, policy, bounds).
2. A canonical record is built from the request and response digests, policy decision, provider,
   model, timestamps and chain predecessor.
3. The record is signed, appended to the JSONL WAL and fsynced, and its leaf is added to the MMR.
4. Only then is the response released. A refusal is recorded on the same chain.
5. A portable proof allows a verifier with an independently obtained root to check inclusion.

The WAL is the authoritative record. SIEM, lakehouse or object-storage copies are derivatives.
Verification is always against the WAL or a bundle exported from it.

## Verify a proof

```bash
python - <<'PY'
from aegis.core.mmr import verify_portable_inclusion
import json

proof = json.load(open("proof.json"))
leaf = open("leaf.bin", "rb").read()
root = "..."  # obtained out of band, not from the gateway that served the proof
print(verify_portable_inclusion(proof, leaf, root))
PY
```

The Python and TypeScript verifiers are in `sdk/`. See `docs/PROVE_IT.md` for the 12-line check and
the three-case test (genuine, altered byte, wrong root).

## Requirements

- Python 3.11+.
- Optional: Redis for distributed rate limiting in strict mode.
- Optional: the Rust extension in `aegis_rust_v2/` for accelerated WAL/forwarding; the Python
  fallbacks are complete.
- Optional: PostgreSQL, DynamoDB or S3 storage providers via extras.

## Documentation

- `docs/architecture/ARCHITECTURE.md`
- `docs/security/THREAT_MODEL.md`
- `docs/operations/DEPLOYMENT_PROFILES.md`
- `docs/DEVELOPER_QUICKSTART.md`
- `docs/PROVE_IT.md`
- `docs/BOUNDARIES.md`
- `docs/operations/TEST_ENVIRONMENT.md` — optional suites and exact environment gates

## Development

```bash
make lint
pytest -q
```

Or, with the pinned toolchain:

```bash
python -m pip install --require-hashes -r requirements.lock
python -m pip install -e ".[dev]"
pytest -q
```

## License

Apache License 2.0. See `LICENSE` and `NOTICE`. Third-party notices are in
`LICENSE-THIRD-PARTY.md`.

This project is distributed as-is, without warranty. Security review, deployment hardening and
target acceptance remain the operator's responsibility.
