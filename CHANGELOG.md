# Changelog

## Unreleased

- Per-call capture manifest: attachments (content-addressed), skills, MCP URL/transport/API-key
  fingerprint, tool calls, observable reasoning, actor/use/trace and optional sender signature.
- `CaptureSpool` keeps attachment writes on a pre-opened fd so the seccomp request path never opens
  a new file; `tools/extract_capture_attachments.py` materialises the blobs by SHA-256.
- The capture hash is bound by the signed node; integrity verification recomputes it.
- `AEGIS_REQUIRE_SENDER_SIGNATURE=true` makes a valid sender Ed25519 signature mandatory.
- Cloud usage events can carry optional sector, use-case, actor-kind, actor-hash and trace
  dimensions for tenant analytics.

## 1.0.0 — 2026-12-06

Initial Apache-2.0 release of **Aegis Core**, the standalone evidence gateway.

- OpenAI-compatible `/v1/chat/completions`, `/v1/messages` and `/v1/completions`.
- Fail-closed strict mode; signed JSONL WAL; SHA-256 MMR v2 inclusion proofs.
- Optional Ed25519 and ML-DSA-65 signing; offline Python and TypeScript verifiers.
- WAF, PII redaction, rate limiting, bounded SSE streaming and forensic export.
- Docker, Compose, Helm and Kubernetes operator manifests.
- No commercial licence enforcement, pricing, customer commitments or hosted-service
  dependency in this repository.
