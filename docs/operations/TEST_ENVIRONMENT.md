---
title: "Test environment and optional suites"
status: active
source_deps:
  - "pyproject.toml"
  - "tests"
updated: "2026-12-07"
owner: "aegis-core"
---

# Test environment and optional suites

The default `aegis-core` command is:

```bash
cd aegis-core
make test
```

On this host it currently reports **7,581 passed, 31 skipped, exit 0**. The skips
below are not silently counted as passes. They are environment-gated suites and
must be run in the matching environment before any release claim of “all tests
passed” is made.

## PostgreSQL, RLS and HA

The following suites require a real disposable PostgreSQL with the audit schema
and RLS policies applied:

- `tests/storage/test_rls_cross_tenant.py`
- `tests/ha/test_ha_sequence.py`
- `tests/test_postgres_concurrent_append_race.py`

Configure both variables, never a production DSN:

```bash
export AEGIS_TEST_PG_DSN='postgresql://…/aegis_audit'
export AEGIS_TEST_POSTGRES_DSN="$AEGIS_TEST_PG_DSN"
```

The RLS suite must first have its policies and `set_tenant_context` function
applied. Running the tests against an empty database is not a pass; it is a
configuration error.

## Rust extension

The default release extension is built with `maturin develop --release`; that
removed the Rust/PQC skips. The optional `zk-spartan` feature builds and installs
but its real proof test crashed with an illegal instruction on the x86 host used
for this run. Do not enable it for a local x86 gate without a CPU-compatible
build; run that suite on a supported target instead.

## SoftHSM2 and ARM MTE

- `tests/test_hsm_softhsm.py` requires `softhsm2-util` and a configured token.
- `tests/test_mte_guard.py` requires ARM Memory Tagging Extension hardware.
  The unavailable-hardware branch is tested; the hardware branch cannot pass on
  x86 and must remain environment-scoped.

## DynamoDB Local

`tests/test_dynamodb_concurrent_append_race.py` requires a real `aioboto3`
installation and a DynamoDB Local endpoint. The conftest stub is not accepted
for this integration test.

## Intentional non-applicable branches

- `tests/test_chaos.py` has one noop branch only valid when a real Prometheus
  metric is present; the installed-metrics branch is exercised instead.
- `tests/test_observability_new.py` skips reloads that would replace real
  Prometheus registry objects with mocks.
- `tests/test_dependency_audit.py` requires `pip-audit`; install it in the test
  environment rather than treating the absence as a pass.

## Acceptance rule

A release cannot state “0 skipped” unless it has run these suites in their
matching environment or explicitly moved them to an optional suite with a
recorded owner decision. Local `aegis-core` is 7,581 passed / 31 environment
skips; that is the truthful result.
