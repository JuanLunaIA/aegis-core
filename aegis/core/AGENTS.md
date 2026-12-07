# Aegis core primitives

## Purpose

MMR, crypto audit, WAL and signing primitives.

## Commands

```bash
cd aegis-core && .venv/bin/python -m pytest tests -q
```

## Local invariants

- Domain separation and hash vectors are frozen; read existing tests before edits.
- Preserve existing uncommitted work; this shard is context, not permission to rewrite.
- If a command or binary is unavailable, report `BLOCKED`/`UNKNOWN`; do not claim pass.

## Dependencies

Read the nearest parent `AGENTS.md` and the root `AGENTS.md` before changing this subtree.

## Evidence

Record exact commands, exit codes and artifact paths in the task report.
