"""CLI script to run large-scale simulated call workload benchmarks (up to 100,000 calls)."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.config import get_settings
from src.database.engine import init_db
from src.models.schemas import BenchmarkConfig
from src.simulation.workload import WorkloadSimulationEngine


async def _run(total_calls: int, concurrency: int, batch_size: int, persist: bool) -> None:
    settings = get_settings()
    await init_db()
    engine = WorkloadSimulationEngine()
    cfg = BenchmarkConfig(
        total_calls=total_calls,
        concurrency=concurrency,
        batch_size=batch_size,
        persist_to_db=persist,
    )
    metrics = await engine.run_benchmark(cfg)

    out_json = Path(settings.reports_dir) / f"benchmark_{total_calls}.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(metrics.model_dump_json(indent=2), encoding="utf-8")

    print(f"Benchmark Run: {metrics.run_id} ({metrics.measurement_scope})")
    print(f"  Calls Processed : {metrics.total_calls_processed:,}")
    print(f"  Duration        : {metrics.total_duration_seconds:.3f} s")
    print(f"  Throughput      : {metrics.throughput_calls_per_sec:,.2f} calls/sec")
    print(f"  Avg / P50 / P95 / P99 (ms): {metrics.avg_latency_ms:.3f} / {metrics.p50_latency_ms:.3f} / {metrics.p95_latency_ms:.3f} / {metrics.p99_latency_ms:.3f}")
    print(f"  Violations / Invariant Failures: {metrics.policy_violations_detected:,} / {metrics.invariant_violations}")
    print(f"  RSS / Peak Traced Memory (MB)  : {metrics.rss_memory_mb:.2f} / {metrics.peak_memory_mb:.2f}")
    print(f"  Error Rate      : {metrics.error_rate * 100:.4f}%")
    print(f"Report saved to {out_json}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run simulated voice-call scale benchmark.")
    parser.add_argument("--calls", type=int, default=100000)
    parser.add_argument("--concurrency", type=int, default=64)
    parser.add_argument("--batch-size", type=int, default=2000)
    parser.add_argument("--no-persist", action="store_true")
    args = parser.parse_args()
    asyncio.run(_run(args.calls, args.concurrency, args.batch_size, not args.no_persist))


if __name__ == "__main__":
    main()
