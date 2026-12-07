# Availability burn-rate runbook

## Symptom

`AegisSLOAvailabilityBurnRate{1H,6H,24H,72H}` is firing. The gateway is refusing
or losing more governed requests than the declared SLO budget allows.

## First 10 minutes

1. Check `/healthz/live` and `/healthz/ready` on the affected replica.
2. Check `/v1/audit/integrity`; a broken evidence chain takes precedence over
   availability.
3. Check Postgres, Redis and upstream provider health from the operator host.
4. If the gateway is fail-closed because a signer or limiter is unavailable,
   do not bypass it; follow the backpressure or incident runbook.

## Verification

```bash
curl -fsS https://<gateway>/healthz/ready
curl -fsS https://<gateway>/v1/audit/integrity
```

## Escalation

Page the on-call owner only when the burn rate is sustained for the alert
window and no rollback restores readiness. Record the start/end, affected
replicas, provider status and the last successful evidence commit.
