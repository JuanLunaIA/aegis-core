<!--
Copyright 2026 Juan Luna
SPDX-License-Identifier: Apache-2.0
-->

# PQC evidence v3 — threat model and compatibility (Phase 0)

**Status:** design and threat model only. No v3 dual-tree, SLH-DSA, witness or
KMS/HSM epoch is implemented by this document.
**Source plan:** `.hermes/plans/2026-12-06_aegis-pqc-evidence-v3.md`.
**Claim boundary:** nothing here supports “quantum-safe”, “Q-Day resistant”,
“unbreakable”, SOC 2, ISO 27001, HIPAA, FedRAMP or an SLA claim.

## Current implementation, measured

`aegis-core` today:

| Area | Measured state |
| --- | --- |
| MMR | SHA-256 with RFC 6962-style v2 domain separation. No SHA3/BLAKE3 dual tree. |
| Commit order | WAL append + `fsync` before a compatible non-streaming response; refusal-as-evidence exists. |
| Signatures | HMAC-SHA256, Ed25519, and real ML-DSA-65 through the Rust extension when built. ML-DSA-65 is FIPS 204 Category 3. |
| HSM | Optional PKCS#11 backend; no HSM monotonic epoch service in the current deployment. |
| Checkpoint | MMR roots/consistency exist; no checkpoint that binds SHA3 and BLAKE3 roots plus witnesses. |
| Witnesses | No ≥3 independent witness quorum. |
| Encryption | Capture/WAL evidence hashes payloads; AES-256-GCM-SIV content encryption is not implemented. |
| KMS/WORM | No KMS-wrapped DEK/KEK lifecycle or WORM public checkpoint service. |
| Python BLAKE3 | The package is not installed in the current `aegis-core` venv; `hashlib` provides SHA3-256 but not BLAKE3. |

The v3 plan must not change v1/v2 roots, signatures or historical proof
verification. A v3 receipt selects a v3 verifier by an explicit version field.

## Threat model

Each row maps an attacker/failure to the check that must exist. A row with
`UNVERIFIED` has no implementation and no evidence.

| ID | Threat / failure | Current control | v3 target | Verifier check | Residual risk |
| --- | --- | --- | --- | --- | --- |
| T1 | Q-Day / harvest-now-decrypt-later against evidence integrity | SHA-256, Ed25519, ML-DSA-65 | Independent SHA3-256 and BLAKE3-256 trees; PQC signatures | Both inclusion paths verify; no short-circuit; checkpoint binds both roots | Libraries, parameters and operational key custody still need target verification |
| T2 | Malicious operator rewrites a record | Hash chain + WAL + signature | Dual tree + public checkpoint + witnesses | Recompute both leaves; verify checkpoint over exact canonical bytes | Operator can withhold a record if no external witness; log completeness is separate |
| T3 | VM snapshot rollback or split view | Local chain/continuity | Monotonic epoch, `prev_checkpoint_hash`, ≥3 witnesses | Cached prior checkpoint consistency; witness quorum over identical bytes | HSM monotonic epoch is not available in the current AWS setup; endpoint rollback can still hide recent data |
| T4 | Signing-key compromise / downgrade | Key/pin checks; HMAC is explicitly weaker | Algorithm ID, pinned keys, ML-DSA-87/SLH-DSA when real | Reject unknown or downgraded scheme; verify against pinned identity | Key rotation, revocation and HSM ceremony remain operational controls |
| T5 | Leaf/node type confusion | v2 domain separation closes the old leaf/node ambiguity | Independent domain tags for both trees and positions | Reject a leaf where a node is expected; reject cross-tree substitution | A new implementation can reintroduce the bug; tests must cover it |
| T6 | Tampered or replayed proof | Proof schema validation, nonce/IDs | Opaque random `call_id`, checkpoint range, replay window | Validate size/index/range/types; reject duplicate; constant-time checks | A compromised verifier endpoint can still lie; offline verification is required |
| T7 | Witness collusion | No witnesses today | ≥3 independent witnesses, 2-of-3 or 3-of-3 | Verify exact checkpoint bytes and each witness identity | Three operators can still collude; independence is organizational, not code |
| T8 | Algorithm deprecation / broken primitive | Versioned MMR schemes | Agility manifest with quorum and drain | Reject revoked algorithm/epoch; flush session tickets and resumption caches | A rushed rotation can break old proofs; dual-write and migration tests are required |
| T9 | Nonce reuse in payload encryption | No AES-GCM-SIV path today | HSM monotonic epoch + transaction counter, per-key uniqueness | Reject reused nonce; bind `key_id`, `alg`, `epoch` in AAD | HSM failure must fail closed; counter persistence is critical |
| T10 | Key destruction vs evidence availability | No content-encryption lifecycle | Separate mutable KMS keys from WORM public checkpoints | Verify ciphertext history without key; key destruction is audited | Destroyed keys make ciphertext unrecoverable by design; retention policy must be explicit |
| T11 | Storage/WORM failure | WAL fsync; no WORM | Durable checkpoint outbox; WORM failure is observable | Alert/reject unanchored state; never claim anchored when the write failed | AWS budget and operations are not funded for a multi-region WORM/witness service |
| T12 | Oversized/malformed input | Size limits and fail-closed parsing | Bounded canonical decoding; no unbounded recursion/allocation | Fuzz/truncation/oversize tests; reject before hashing | CPU/memory DoS remains possible if limits are wrong |

## Canonical v3 envelope (contract)

```text
ReceiptV3 {
  version: "aegis-evidence/v3",
  call_id: opaque 128-bit random,
  leaf_index: u64,
  mmr_size: u64,
  leaf_sha3: 32 bytes,
  leaf_blake3: 32 bytes
}

CheckpointV3 {
  version: "aegis-checkpoint/v3",
  log_id: 32 bytes,
  mmr_size: u64,
  root_sha3: 32 bytes,
  root_blake3: 32 bytes,
  prev_checkpoint_hash: 32 bytes,
  alg_sha3: "sha3-256",
  alg_blake3: "blake3-256",
  sig_alg: string,
  timestamp: u64,
  operator_sig: bytes,
  witness_sigs: [bytes]
}
```

Rules:

1. The v3 verifier checks both trees, the exact `mmr_size`, the checkpoint
   signature and the consistency proof against the last accepted checkpoint.
2. A missing BLAKE3 implementation is a hard failure; SHA-256 is not a
   substitute and must never be labelled BLAKE3.
3. The checkpoint canonicalization is fixed (JCS or canonical CBOR) and tested
   byte-for-byte; signatures sign those bytes, not a Python object repr.
4. v1/v2 receipts remain valid under their original verifiers. No historical
   root is recomputed or silently upgraded.
5. `call_id` is random and opaque; it is not derived from a user, email, tenant
   or prompt.

## Compatibility rules

- New fields are additive and version-discriminated.
- Old verifiers must reject an unknown version rather than guessing.
- New verifiers must accept v1/v2 only through their existing code paths and
  test vectors.
- A checkpoint with v3 fields but a v2 discriminator is invalid.
- No production switch is allowed until the v3 verifier, mutation tests and
  v1/v2 backward-compatibility tests pass.

## Phase 0 acceptance

- [x] Current state and claim boundary recorded.
- [x] Threat → control → verifier → residual-risk matrix recorded.
- [x] v3 canonical envelope and compatibility rules defined.
- [ ] Phase 1 implementation and tests (blocked: BLAKE3 dependency not declared
      or installed; no dual-tree code exists).
- [ ] Independent review of the canonicalization and key/witness operations.
- [ ] Target-environment HSM/KMS/WORM feasibility and cost decision.

## Phase 1 blocker

Phase 1 requires a real BLAKE3 implementation. The current `aegis-core` venv
does not provide one (`blake3` is absent; SHA3-256 comes from `hashlib` /
`cryptography`, but BLAKE3 does not). The next safe measurement is:

```bash
cd /home/luna/AEGIS-LATENT-CORE/aegis-core
.venv/bin/python -c 'import blake3; print(blake3.__version__)'
```

If that fails, declare and lock the dependency (with license review), install it
in a disposable environment, and only then write the failing v3 mutation tests.
Do not implement a SHA-256 fallback and call it dual-tree.
