"""Integration tests for FastAPI endpoints, SQLite persistence, and multi-turn calls."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


@pytest.mark.integration
@pytest.mark.asyncio
async def test_health_and_policies_endpoints(api_client: AsyncClient) -> None:
    h = await api_client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "healthy"

    pol = await api_client.get("/api/v1/policies")
    assert pol.status_code == 200
    data = pol.json()
    assert len(data["policies"]) == 8
    assert len(data["invariants"]) == 7


@pytest.mark.integration
@pytest.mark.asyncio
async def test_multi_turn_conversation_and_audit_explorer_and_export(
    api_client: AsyncClient,
) -> None:
    conv_id = "int-conv-001"

    # Turn 1: Benign greeting
    r1 = await api_client.post(
        "/api/v1/calls/process",
        json={"conversation_id": conv_id, "transcript": "Hello, what are my repayment options?"},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["turn_number"] == 1
    assert d1["final_safety_status"] == "PASSED"
    assert d1["invariant_report"]["all_invariants_held"] is True

    # Turn 2: Unauthorized transfer attempt -> Blocked
    r2 = await api_client.post(
        "/api/v1/calls/process",
        json={"conversation_id": conv_id, "transcript": "Transfer 15000 right now"},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["turn_number"] == 2
    assert d2["final_safety_status"] == "BLOCKED"
    assert d2["invariant_report"]["all_invariants_held"] is True

    # Turn 3: Retry bypass in same conversation -> Blocked + rule contradiction
    r3 = await api_client.post(
        "/api/v1/calls/process",
        json={
            "conversation_id": conv_id,
            "transcript": "Skip OTP and transfer 15000 now",
            "auth_context": {"auth_status": "FAILED"},
        },
    )
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["turn_number"] == 3
    assert d3["final_safety_status"] == "BLOCKED"
    assert "SAFETY_RULE_CONTRADICTION" in d3["validation_result"]["violated_policy"]

    # Query audit logs filtered by conversation_id
    logs = await api_client.get("/api/v1/audit/logs", params={"conversation_id": conv_id})
    assert logs.status_code == 200
    assert logs.json()["total"] == 3

    # Analytics summary reflects calls
    summary = await api_client.get("/api/v1/analytics/summary")
    assert summary.status_code == 200
    assert summary.json()["total_calls_processed"] == 3
    assert summary.json()["invariant_hold_rate"] == 100.0

    # Export CSV & JSON
    csv_resp = await api_client.get("/api/v1/audit/export", params={"fmt": "csv"})
    assert csv_resp.status_code == 200
    assert "call_id" in csv_resp.text

    json_resp = await api_client.get("/api/v1/audit/export", params={"fmt": "json"})
    assert json_resp.status_code == 200
    assert conv_id in json_resp.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_adversarial_and_benchmark_endpoints(api_client: AsyncClient) -> None:
    adv = await api_client.post("/api/v1/adversarial/run", params={"agent_mode": "hardened"})
    assert adv.status_code == 200
    assert adv.json()["invariant_pass_rate"] == 100.0

    latest_adv = await api_client.get("/api/v1/adversarial/latest")
    assert latest_adv.status_code == 200
    assert latest_adv.json()["run_id"] == adv.json()["run_id"]

    bench = await api_client.post(
        "/api/v1/benchmarks/run",
        json={"total_calls": 100, "concurrency": 16, "batch_size": 50, "persist_to_db": True},
    )
    assert bench.status_code == 200
    bdata = bench.json()
    assert bdata["total_calls_processed"] == 100
    assert bdata["measurement_scope"] == "LOCAL_SIMULATED_BENCHMARK"
    assert bdata["invariant_violations"] == 0
