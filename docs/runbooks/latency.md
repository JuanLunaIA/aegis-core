# Latency burn-rate runbook

## Symptom

`AegisSLOLatencyBurnRate{1H,6H,24H,72H}` is firing. The gateway is spending
more of its latency error budget than the declared SLO allows.

## First 10 minutes

1. Compare `/metrics` p95/p99 and upstream provider latency.
2. Check connection pool saturation and Postgres/Redis latency.
3. Check whether the latency is in ingestion, model call, sealing or streaming.
4. Do not disable evidence or the fail-closed path to recover latency.

## Verification

```bash
curl -fsS https://<gateway>/metrics | grep -E 'aegis_.*(latency|duration)'
curl -fsS https://<gateway>/v1/audit/integrity
```

## Escalation

Record the provider, model, route, replica and time window. If the latency is
provider-side, follow the provider incident; if it is WAL/fsync-side, follow
the backpressure runbook.
