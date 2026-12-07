# Aegis Rust/PyO3 boundary

## Purpose

Rust extension and FFI entrypoints.

## Commands

```bash
cd aegis-core/aegis_rust_v2 && cargo test --workspace
```

## Local invariants

- Release the GIL before locks; no unwrap/expect/panic in FFI; copy borrowed Python buffers.
- Preserve existing uncommitted work; this shard is context, not permission to rewrite.
- If a command or binary is unavailable, report `BLOCKED`/`UNKNOWN`; do not claim pass.

## Dependencies

Read the nearest parent `AGENTS.md` and the root `AGENTS.md` before changing this subtree.

## Evidence

Record exact commands, exit codes and artifact paths in the task report.
