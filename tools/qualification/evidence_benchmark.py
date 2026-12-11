#!/usr/bin/env python3
"""Reproducible real-commit latency, throughput, memory and integrity evidence."""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import resource
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from aegis.core.crypto_audit import CryptographicAuditLedger


def _percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    index = max(0, min(len(sorted_values) - 1, int(len(sorted_values) * fraction + 0.999999) - 1))
    return sorted_values[index]


def run_benchmark(*, count: int, workers: int, wal_path: Path, seed: int) -> dict[str, Any]:
    """Commit real records concurrently and return raw plus aggregate measurements."""
    if count < 1 or workers < 1:
        raise ValueError("count and workers must be positive")
    rng = random.Random(seed)  # noqa: S311 - deterministic payload bytes, not cryptography
    payloads = [rng.randbytes(256) for _ in range(count)]
    ledger = CryptographicAuditLedger(str(wal_path), signing_key="")
    started = time.perf_counter()

    def commit(index: int) -> float:
        before = time.perf_counter()
        ledger.commit_forensic(
            state_id=f"bench-{index:09d}",
            request_bytes=f"benchmark request {index}".encode(),
            response_bytes=payloads[index],
        )
        return (time.perf_counter() - before) * 1000.0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        latencies = list(pool.map(commit, range(count)))
    elapsed = time.perf_counter() - started
    valid, bad_index = ledger.verify_integrity()
    ids = [node.state_id for node in ledger.chain]
    usage = resource.getrusage(resource.RUSAGE_SELF)
    ordered = sorted(latencies)
    result = {
        "count": count,
        "workers": workers,
        "seed": seed,
        "integrity_valid": bool(valid),
        "first_bad_index": bad_index,
        "duplicates": len(ids) - len(set(ids)),
        "elapsed_seconds": elapsed,
        "throughput_commits_per_second": count / elapsed,
        "max_rss_kib": usage.ru_maxrss,
        "p50_ms": _percentile(ordered, 0.50),
        "p95_ms": _percentile(ordered, 0.95),
        "p99_ms": _percentile(ordered, 0.99),
        "max_ms": ordered[-1],
        "latencies_ms": latencies,
    }
    ledger.close()
    return result


def _processor_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def _commit_sha() -> str:
    root = Path(__file__).resolve().parents[2]
    return subprocess.check_output(  # noqa: S603 - fixed git argv, never a shell
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument("--wal", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True)
    args = parser.parse_args()
    result = run_benchmark(
        count=args.count, workers=args.workers, wal_path=args.wal, seed=args.seed
    )
    result.update(
        {
            "commit": _commit_sha(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": _processor_name(),
            "cpu_count": os.cpu_count(),
            "injected_delay_seconds": 0,
            "wal": str(args.wal),
        }
    )
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps({key: value for key, value in result.items() if key != "latencies_ms"}, indent=2)
    )
    return 0 if result["integrity_valid"] and result["duplicates"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
