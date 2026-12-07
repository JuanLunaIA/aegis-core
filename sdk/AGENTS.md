# Aegis SDKs

## Purpose

Python and TypeScript SDK clients and verifiers.

## Commands

```bash
cd aegis-core && .venv/bin/python -m pytest sdk/python/tests -q
```

## Local invariants

- Do not invent endpoints; keep compatibility tests with the cloud OpenAPI.
- Preserve existing uncommitted work; this shard is context, not permission to rewrite.
- If a command or binary is unavailable, report `BLOCKED`/`UNKNOWN`; do not claim pass.

## Dependencies

Read the nearest parent `AGENTS.md` and the root `AGENTS.md` before changing this subtree.

## Evidence

Record exact commands, exit codes and artifact paths in the task report.
