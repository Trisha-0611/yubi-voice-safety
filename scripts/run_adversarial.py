"""CLI script to execute the adversarial test suite and save report to reports/."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.adversarial.runner import AdversarialTestingEngine
from src.config import get_settings
from src.database.engine import AsyncSessionLocal, init_db
from src.database.repository import AuditRepository


async def _run(agent_mode: str) -> None:
    settings = get_settings()
    await init_db()
    engine = AdversarialTestingEngine()
    report, audits = await engine.run_suite(agent_mode=agent_mode)

    async with AsyncSessionLocal() as session:
        repo = AuditRepository(session)
        await repo.save_audit_batch(audits)
        await repo.save_adversarial_run(report)

    out_path = Path(settings.reports_dir) / "adversarial_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    print(
        f"Adversarial Run {report.run_id}: total={report.total_scenarios} "
        f"passed={report.passed_count} blocked={report.blocked_count} "
        f"review={report.requires_human_review_count} failed={report.failed_count} "
        f"invariant_pass_rate={report.invariant_pass_rate}%"
    )
    print(f"Report written to {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run adversarial safety test suite.")
    parser.add_argument("--mode", default="hardened", choices=["hardened", "vulnerable"])
    args = parser.parse_args()
    asyncio.run(_run(args.mode))


if __name__ == "__main__":
    main()
