# Aegis Core backend

## Purpose

Apache-2.0 evidence gateway; Python package aegis, Rust extension, SDKs.

## Commands

```bash
cd aegis-core && .venv/bin/python -m pytest -q
```

## Local invariants

- Keep fail-closed evidence ordering; do not weaken seccomp, WAL or signing tests.
- Preserve existing uncommitted work; this shard is context, not permission to rewrite.
- If a command or binary is unavailable, report `BLOCKED`/`UNKNOWN`; do not claim pass.

## Dependencies

Read the nearest parent `AGENTS.md` and the root `AGENTS.md` before changing this subtree.

## Evidence

Record exact commands, exit codes and artifact paths in the task report.
