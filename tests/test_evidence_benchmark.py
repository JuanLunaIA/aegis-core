"""Small behavioral contract for the reproducible evidence benchmark."""

from __future__ import annotations

from tools.qualification.evidence_benchmark import run_benchmark


def test_benchmark_records_real_commits_and_metrics(tmp_path) -> None:
    result = run_benchmark(
        count=8,
        workers=2,
        wal_path=tmp_path / "benchmark.wal",
        seed=7,
    )
    assert result["count"] == 8
    assert result["integrity_valid"] is True
    assert result["duplicates"] == 0
    assert result["throughput_commits_per_second"] > 0
    assert result["max_rss_kib"] > 0
    assert len(result["latencies_ms"]) == 8
    assert result["p50_ms"] <= result["p95_ms"] <= result["p99_ms"] <= result["max_ms"]
