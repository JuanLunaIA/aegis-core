# Changelog

## 1.0.0 — 2026-12-06

Initial Apache-2.0 release of **Aegis Core**, the standalone evidence gateway.

- OpenAI-compatible `/v1/chat/completions`, `/v1/messages` and `/v1/completions`.
- Fail-closed strict mode; signed JSONL WAL; SHA-256 MMR v2 inclusion proofs.
- Optional Ed25519 and ML-DSA-65 signing; offline Python and TypeScript verifiers.
- WAF, PII redaction, rate limiting, bounded SSE streaming and forensic export.
- Docker, Compose, Helm and Kubernetes operator manifests.
- No commercial licence enforcement, pricing, customer commitments or hosted-service
  dependency in this repository.
