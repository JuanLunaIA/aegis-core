# Optional pre-execution authority tokens

Aegis Core accepts an opt-in Ed25519 authority token on `/v1/chat/completions`, `/v1/messages`, and `/v1/completions`. The feature is off when `AEGIS_AUTHORITY_PUBLIC_KEY` is empty; existing requests are unchanged.

## Execution gate

Set `AEGIS_AUTHORITY_PUBLIC_KEY` to the 32-byte public key as 64 lowercase hex characters, and optionally:

- `AEGIS_AUTHORITY_NONCE_DB`: SQLite one-time nonce set (default `./aegis-authority-nonces.db`).
- `AEGIS_AUTHORITY_MAX_TTL_SECONDS`: maximum signed lifetime (default 300, maximum 3600).

Send the JSON token in `X-Aegis-Authority`. Before the WAF or provider runs, the gateway verifies:

- Ed25519 signature against the configured out-of-band public key;
- `request_hash = SHA-256(exact HTTP request-body bytes)`;
- `policy_hash = SHA-256(canonical_json({endpoint, tenant_id, model, waf_strict_mode}))`;
- `scope = exact URL path`;
- `issued_at <= gateway_time < expires_at` and lifetime within the configured bound;
- the nonce has never been consumed, using one atomic SQLite `INSERT` guarded by `PRIMARY KEY`.

The provider is not called when any check fails. A valid token is consumed even if a later WAF or provider decision fails: this is deliberate one-shot authority, not a retry credential.

Use `aegis.core.authority.authority_policy` and `issue_authority_token` to construct a token with the same policy derivation. Reformatting the JSON body changes its hash and invalidates the token.

## Evidence receipt

After successful verification, the evidence manifest contains an `aegis-authority-receipt/v1` object with issuer, token ID, request/policy hashes, scope, nonce, and validity times. It does not contain the signature or bearer token. `X-Aegis-Authority` is removed from captured request headers. Streaming terminal evidence includes the same receipt; terminal-outbox recovery currently preserves the established terminal fields, not this new optional manifest.

## What offline verification does and does not prove

`verify_authority_token` is stateless. It proves signature, bindings, schema, and time validity. It cannot prove freshness or first use. Only `AuthorityGuard` plus the shared nonce database provides the one-time execution property.

The gateway host clock is therefore part of the trust boundary. An attacker who can move it can make a token appear unexpired; clock synchronization does not replace nonce consumption.

Nonce uniqueness is permanent by design. Do not delete old rows, restore an older nonce database, or copy a database from another trust domain. Back up and restore the nonce database with the same custody as the authority public-key configuration. Loss of the database loses replay evidence, not the ability to verify signatures.

A receipt proves that a token passed this gate and was included in signed evidence. It does not prove the issuer's business authorization, the safety of the model output, or legal admissibility.
