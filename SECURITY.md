# Security policy

## Supported versions

Only the latest published release of Aegis Core receives security fixes. There is no LTS branch and
no back-port guarantee.

## Reporting a vulnerability

Email **security@aegislatent.com** with:

- the affected version or commit;
- a minimal reproduction (request, configuration, and expected/actual behaviour);
- the impact you believe is reachable;
- whether you intend to publish, and your preferred disclosure date.

Do not open a public issue for a suspected vulnerability. If you need an encrypted channel, say so in
the first message and a key will be provided.

## Scope

The gateway request path, authentication, policy/WAF, rate limiting, WAL and MMR, proof verification,
forensic export, streaming bounds, and the Python/TypeScript verifiers.

Out of scope: a deployment's TLS terminator, reverse proxy, cloud IAM, database, secret manager,
filesystem, kernel, backups, and any third-party provider. Those are operator controls and require
target acceptance.

## Boundaries

- Tampering is **detected**, not prevented.
- HMAC signatures provide integrity under a shared key; they are not non-repudiation.
- No SOC 2, ISO 27001, HIPAA, FedRAMP, PCI DSS or court-admissibility claim is made.
- No SLA, 24/7 staffing, or warranty is offered by this repository.
- A proof establishes inclusion under a trusted root; obtaining that root independently is the
  verifier's responsibility.

## Disclosure

Reports are acknowledged on a best-effort basis. The default coordination window is 90 days from
acknowledgement, or a date agreed with the reporter. Credit is given unless the reporter asks
otherwise.
