# Aegis HTTP/ASGI transport

## Purpose

Proxy app, provider routing, metering and capture-manifest extraction.

## Commands

```bash
cd aegis-core && .venv/bin/python -m pytest tests/proxy -q
```

## Local invariants

- Transport only; no test bypass; preserve fail-closed response and evidence ordering.
- Preserve existing uncommitted work; this shard is context, not permission to rewrite.
- If a command or binary is unavailable, report `BLOCKED`/`UNKNOWN`; do not claim pass.

## Dependencies

Read the nearest parent `AGENTS.md` and the root `AGENTS.md` before changing this subtree.

## Evidence

Record exact commands, exit codes and artifact paths in the task report.
