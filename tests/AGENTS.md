# Aegis core tests

## Purpose

Unit, integration, security and property suites.

## Commands

```bash
cd aegis-core && .venv/bin/python -m pytest -q
```

## Local invariants

- No live SaaS calls; keep deterministic fixtures; tests must fail before a fix.
- Preserve existing uncommitted work; this shard is context, not permission to rewrite.
- If a command or binary is unavailable, report `BLOCKED`/`UNKNOWN`; do not claim pass.

## Dependencies

Read the nearest parent `AGENTS.md` and the root `AGENTS.md` before changing this subtree.

## Evidence

Record exact commands, exit codes and artifact paths in the task report.
