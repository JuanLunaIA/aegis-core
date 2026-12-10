# Aegis Core — deployment guide

This guide deploys the **standalone `aegis-core` repository**. It never points
at `aegis-latent-core`, the legacy commercial tree, or its GitHub repository.

## Release identity

- Source: `https://github.com/JuanLunaIA/aegis-core`
- Package metadata: `aegis-latent-core` version `6.0.0`
- Python: 3.11+
- License: Apache-2.0
- Container image name: `ghcr.io/juanlunaia/aegis-core:6.0.0`

> The PyPI name `aegis-core` is currently owned by an unrelated package.
> Do not claim `pip install aegis-core` installs this project. Install from the
> Git tag or a locally built wheel until a non-conflicting distribution name is
> published.

## 1. Install from Git

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "git+https://github.com/JuanLunaIA/aegis-core.git@v6.0.0"
python -m pip check
aegis --help
```

For a reviewed, hash-pinned install from a checkout:

```bash
git clone https://github.com/JuanLunaIA/aegis-core.git
cd aegis-core
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
python -m pip check
```

## 2. Install from a wheel

```bash
cd aegis-core
python -m build --wheel
python -m pip install dist/aegis_latent_core-6.0.0-py3-none-any.whl
```

Verify the wheel belongs to this source commit:

```bash
python -m pip show aegis-latent-core
sha256sum dist/aegis_latent_core-6.0.0-py3-none-any.whl
```

## 3. Run the gateway

Use development mode only on a loopback development host:

```bash
export AEGIS_SECURITY_ENFORCEMENT_MODE=development
export AEGIS_BACKEND_URL=https://api.your-provider.example/v1
export AEGIS_BACKEND_API_KEY="$(printf '%s' 'provider-key')"
export AEGIS_API_KEYS=dev-client-key
export AEGIS_AUDIT_API_KEYS=dev-audit-key
export AEGIS_SIGNING_KEY="$(openssl rand -hex 32)"
aegis-server
```

Production uses `strict` mode and requires durable evidence, a configured
signer, a distributed limiter, LSM/seccomp where available, and a TLS
terminator. Do not call a loopback development process a production deployment.

## 4. Build the container

```bash
cd aegis-core
docker build -f deploy/docker/Dockerfile -t ghcr.io/juanlunaia/aegis-core:6.0.0 .
docker run --rm \
  --read-only \
  --cap-drop=ALL \
  --security-opt no-new-privileges=true \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -p 127.0.0.1:8080:8080 \
  --env-file .env \
  -v aegis-wal:/data \
  ghcr.io/juanlunaia/aegis-core:6.0.0
```

The image's default posture is strict. It fails closed when required secrets,
Redis, a signing key or kernel controls are absent. Load the seccomp profile
from `deploy/seccomp/aegis.json` and the AppArmor profile from
`deploy/apparmor/aegis.profile` before production.

## 5. Compose

```bash
cd aegis-core
cp .env.example .env
# Set all required variables in your secure environment; never commit them.
docker compose -f deploy/docker/docker-compose.yml up -d
docker compose -f deploy/docker/docker-compose.yml ps
curl -fsS http://127.0.0.1:8080/health
```

The compose file intentionally refuses to start without the required secrets
and Redis URL. It is not a sandbox or a proof of production readiness.

## 6. Helm

```bash
cd aegis-core
kubectl create secret generic aegis-keys \
  --from-literal=AEGIS_BACKEND_API_KEY=... \
  --from-literal=AEGIS_API_KEYS=... \
  --from-literal=AEGIS_AUDIT_API_KEYS=... \
  --from-literal=AEGIS_SIGNING_KEY=...
helm upgrade --install aegis-core deploy/helm \
  --set aegis.backendUrl=https://api.your-provider.example/v1 \
  --set image.tag=6.0.0
kubectl rollout status statefulset/aegis-core
```

The chart requires an external Redis endpoint and a caller-provided Secret. The
single-writer WAL rule is intentional: do not set `aegis.workers` above `1` on
one volume.

## 7. Post-deploy acceptance

Run these against the deployed target, not against localhost:

```bash
curl -fsS https://gateway.example/health
curl -fsS https://gateway.example/version
curl -fsS https://gateway.example/readyz
curl -sS -o /dev/null -w '%{http_code}\n' https://gateway.example/v1/audit
```

Expected: health/version/readyz succeed; unauthenticated audit returns 401 or
403 at the edge. A 200 on `/health` alone is not acceptance. Verify the running
artifact hash against the release record, and exercise a governed completion and
an offline proof before calling the deployment ready.

## 8. Rollback

Keep the previous image digest and the deploy record. Roll back with:

```bash
helm rollback aegis-core <revision>
# or redeploy the previous immutable image digest
docker compose -f deploy/docker/docker-compose.yml up -d
```

Verify `/health`, `/readyz` and the WAL integrity after rollback. Do not delete
evidence or rotate keys during a rollback unless the incident runbook requires it.
