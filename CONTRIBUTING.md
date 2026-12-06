# Contributing

Aegis Core is licensed under the Apache License 2.0. By submitting a contribution you agree to
license it under the same terms. No CLA is required.

## Before you start

- Read `SECURITY.md` and `docs/BOUNDARIES.md`.
- For a security issue, do not open a public issue; email security@aegislatent.com.
- Keep changes small and focused. One concern per pull request.

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy --strict aegis
pytest -q
```

The suite must pass without network access, without a live provider, and without a production
database. Tests that need external services must be marked and skipped by default.

## Commits

- Sign off every commit with `git commit -s` (Developer Certificate of Origin 1.1).
- Write the reason, not the diff: what changed, why, and what observation proves it.
- Do not commit secrets, credentials, customer data, WAL records, generated artifacts, or local
  instruction files.

## Pull requests

- Include a test that fails before the change and passes after it.
- State the boundary: what the change does **not** prove.
- Update the relevant document when behaviour or a limit changes.
- Do not weaken a fail-closed path to make a test pass.

## Code style

- Python 3.11+, `ruff` and `mypy --strict`.
- Functions should stay small; one-way dependencies; no drive-by refactors.
- Comments explain a non-obvious invariant or a trap, not the syntax.
