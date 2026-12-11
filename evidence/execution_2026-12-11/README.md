# Evidence run — 2026-12-11

Base commit: `cc3ad7779eb6183418447d0b7876fed6723f8806` (Wave 3.2). Benchmark and crash artifacts were generated from that commit plus the uncommitted Wave 3.4 benchmark tool included here.

## Included artifacts

| Artifact | Observed result |
| --- | --- |
| `aegis-latent-core.cdx.json` | CycloneDX 1.7, 332 components, syft 1.52.0; SHA-256 `84c04cd57edf441cbbd671a59886903466bacad5e25ddd0fe529de92d79eca46` |
| `formal-gate.txt` | Z3 4.16.0 expected results matched; Lean 4.33.0 verified 9 theorems without `sorry`/extra axioms; TLC `308bdb6` checked 3 models and all witness invariants were violated as expected; `formal_gate=passed` |
| `kani-0.68.0.txt` | Kani 0.68.0 / CBMC 6.11.0: 11 successfully verified harnesses, 0 failures |
| `miri-36-pure-tests.txt` | Miri nightly-2026-09-09: 36 passed, 61 filtered out, 12,240.00 s |
| `evidence-benchmark.json` | 2,000 real WAL+fsync commits, 32 workers, integrity valid, 0 duplicates; p50 21.954 ms, p95 31.111 ms, p99 55.253 ms, max 63.050 ms; 1,356.0 commits/s; max RSS 49,828 KiB |
| `wal-crash-soak.json` | 20 SIGKILL rounds, 8,808 acknowledged commits, 0 lost, 0 duplicates, every recovered chain valid |
| `provenance.json` | Hashes, versions, source state, scopes and limitations |
| `SHA256SUMS` | Per-artifact hashes |
| `*.minisig`, `local-minisign.pub` | Local integrity signatures over the SBOM, provenance and hash manifest |

## Commands

```bash
PATH="$PWD/.tools/lean-4.33.0-linux/bin:$PATH" \
TLA_JAR="$PWD/.tools/tla2tools-v1.8.0.jar" \
TLA_SOURCE_REVISION=308bdb6df1b3f4e3cea97d274c9624d41c70d884 \
MODEL_TIMEOUT_SECONDS=300 ./scripts/verify_formal_artifacts.sh

PATH="/home/luna/AEGIS-LATENT-CORE/aegis-core/.tools/kani/bin:$PATH" cargo kani
# run in aegis_rust_v2/

cargo +nightly-2026-09-09 miri test mmr::tests
# run in aegis_rust_v2/

.venv/bin/python tools/qualification/evidence_benchmark.py \
  --count 2000 --workers 32 --seed 20261211 \
  --wal /home/luna/.hermes/cache/scratch/evidence-benchmark.wal \
  --json evidence/execution_2026-12-11/evidence-benchmark.json

.venv/bin/python tools/qualification/wal_crash_soak.py \
  --rounds 20 --seed 20261211 \
  --json evidence/execution_2026-12-11/wal-crash-soak.json
```

Signature verification:

```bash
for file in aegis-latent-core.cdx.json provenance.json SHA256SUMS; do
  minisign -V -p local-minisign.pub -m "$file" -x "$file.minisig"
done
sha256sum -c SHA256SUMS
```

## Boundaries that remain

- The signing key is an ephemeral local key created for this evidence run. It proves byte integrity, not publisher identity, transparency-log inclusion or release provenance. The private key is not committed.
- Miri's unfiltered workspace run aborts at `Py_IsInitialized`, a foreign function Miri does not support. Only the 36 pure MMR/CRDT tests are claimed.
- `zk-spartan` is not measured: this Intel i5-4300U (Haswell) lacks ADX/ADOX, and the installed extension reports `has_zk_native=False`. No native Spartan2 proof was generated or verified.
- The 2,000-commit benchmark and SIGKILL soak ran on one shared 4-vCPU host. Latency includes thread scheduling and storage. They are not SLOs or production-capacity claims.
- SIGKILL leaves the OS page cache intact: crash recovery covers replay and torn tails, not power loss.
- No registry, OCI image, cloud resource, DNS record or production deployment was mutated or read back.
