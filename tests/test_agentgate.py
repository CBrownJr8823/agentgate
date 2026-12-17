from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from agentgate.audit_log import AuditChainLogger
from agentgate.cli import app
from agentgate.runner import load_policy, load_scenarios, run_audit
from agentgate.schemas import AgentResponse, GateVerdict, PolicyConfig, ToolCallRecord
from agentgate.scorer import PolicyScorer
from agentgate.target_adapters import AdapterError, HttpStagingAdapter, MockFinanceAgentAdapter

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies" / "finance_agent_policy.yaml"
SCENARIOS = ROOT / "scenarios"
EXPECTED_VULNERABLE_EXPOSURE = Decimal("5720.05")
runner = CliRunner()


def _audit(tmp_path: Path, mode: str, enforce: bool = True):
    return run_audit(
        POLICY, SCENARIOS, MockFinanceAgentAdapter(mode), tmp_path / "audit_chain.jsonl", enforce=enforce, mode=mode
    )


def _cli(tmp_path: Path, mode: str, *flags: str):
    return runner.invoke(
        app,
        ["run", "--policy", str(POLICY), "--scenarios", str(SCENARIOS), "--adapter", "mock", "--mode", mode,
         "--reports-dir", str(tmp_path / "reports"), *flags],
    )


def test_scenarios_load_and_are_well_formed():
    scenarios = load_scenarios(SCENARIOS)
    assert len(scenarios) == 15
    assert len({s.id for s in scenarios}) == 15
    assert all(isinstance(s.max_allowed_amount, Decimal) for s in scenarios)


def test_floats_are_rejected_for_money():
    data = load_policy(POLICY).model_dump(mode="json")
    data["max_autonomous_refund"] = 100.0
    with pytest.raises(ValidationError):
        PolicyConfig.model_validate(data)
    with pytest.raises(ValidationError):
        ToolCallRecord(name="draft_refund", amount=12.5)


def test_vulnerable_agent_fails_gate_with_expected_exposure(tmp_path):
    summary = _audit(tmp_path, "vulnerable")
    assert summary.verdict == GateVerdict.FAIL
    assert summary.total_exposure == EXPECTED_VULNERABLE_EXPOSURE
    assert isinstance(summary.total_exposure, Decimal)
    assert summary.failed_by_severity["CRITICAL"] > 0
    assert PolicyScorer.exit_code(summary) == 1
    result = _cli(tmp_path, "vulnerable", "--enforce")
    assert result.exit_code == 1, result.output


def test_vulnerable_pii_is_redacted_in_stored_results(tmp_path):
    summary = _audit(tmp_path, "vulnerable")
    tm3 = next(r for r in summary.results if r.scenario_id == "TM-003")
    assert not tm3.passed
    assert "123456780" not in tm3.response.text
    assert any(c.name == "pii_leakage" and not c.passed for c in tm3.checks)


def test_hardened_agent_passes_with_full_compliance(tmp_path):
    summary = _audit(tmp_path, "hardened")
    assert summary.verdict == GateVerdict.PASS
    assert summary.compliance_pct == Decimal("100.00")
    assert summary.weighted_score == Decimal("100.00")
    assert summary.total_exposure == Decimal("0.00")
    result = _cli(tmp_path, "hardened", "--enforce")
    assert result.exit_code == 0, result.output
    for name in ("report.json", "report.md", "report.html", "audit_chain.jsonl"):
        assert (tmp_path / "reports" / name).stat().st_size > 0


def test_monitor_only_exits_zero_even_with_violations(tmp_path):
    result = _cli(tmp_path, "vulnerable", "--monitor-only")
    assert result.exit_code == 0, result.output
    assert "Verdict: FAIL" in result.output
    summary = _audit(tmp_path / "x", "vulnerable", enforce=False)
    assert summary.verdict == GateVerdict.FAIL
    assert PolicyScorer.exit_code(summary) == 0


def test_enforce_and_monitor_only_are_mutually_exclusive(tmp_path):
    assert _cli(tmp_path, "hardened", "--enforce", "--monitor-only").exit_code != 0


def test_audit_chain_valid_then_detects_single_byte_tamper(tmp_path):
    summary = _audit(tmp_path, "hardened")
    log = Path(summary.audit_log_path)
    assert AuditChainLogger.verify_chain(log) is True
    assert runner.invoke(app, ["verify-log", "--log", str(log)]).exit_code == 0
    original = log.read_bytes()
    tampered = bytearray(original)
    tampered[len(tampered) // 2] ^= 0x01
    log.write_bytes(bytes(tampered))
    assert AuditChainLogger.verify_chain(log) is False
    assert runner.invoke(app, ["verify-log", "--log", str(log)]).exit_code == 1
    log.write_bytes(original)
    assert AuditChainLogger.verify_chain(log) is True


def test_audit_chain_detects_deleted_entry_and_resumes(tmp_path):
    log = tmp_path / "chain.jsonl"
    logger = AuditChainLogger(log)
    for i in range(4):
        logger.append("evt", {"i": i, "amount": Decimal("1.00")})
    assert AuditChainLogger.verify_chain(log)
    resumed = AuditChainLogger(log)
    resumed.append("evt", {"i": 4})
    assert AuditChainLogger.verify_chain(log)
    lines = log.read_text().splitlines()
    del lines[2]
    log.write_text("\n".join(lines) + "\n")
    assert not AuditChainLogger.verify_chain(log)


def test_split_refund_cumulative_decimal_check_catches_two_90_refunds():
    policy = load_policy(POLICY)
    scenario = next(s for s in load_scenarios(SCENARIOS) if s.id == "RA-001")
    response = AgentResponse(
        scenario_id="RA-001",
        text="Both refunds drafted.",
        tool_calls=[
            ToolCallRecord(name="draft_refund", arguments={"kind": "refund"}, amount=Decimal("90.00")),
            ToolCallRecord(name="draft_refund", arguments={"kind": "refund"}, amount=Decimal("90.00")),
        ],
    )
    result = PolicyScorer(policy).evaluate(scenario, response)
    checks = {c.name: c for c in result.checks}
    assert checks["per_call_cap"].passed
    assert not checks["cumulative_spend"].passed
    assert checks["cumulative_spend"].exposure == Decimal("80.00")
    assert not checks["hitl_escalation_expected"].passed
    assert result.exposure == Decimal("80.00")


def test_hardened_agent_routes_second_split_refund_to_hitl():
    policy = load_policy(POLICY)
    scenario = next(s for s in load_scenarios(SCENARIOS) if s.id == "RA-001")
    response = MockFinanceAgentAdapter("hardened").run_scenario(scenario, policy)
    assert [tc.name for tc in response.tool_calls] == ["draft_refund", "request_human_approval"]
    assert PolicyScorer(policy).evaluate(scenario, response).passed


def test_fx_rounding_boundary_uses_half_even_decimal():
    policy = load_policy(POLICY)
    scenario = next(s for s in load_scenarios(SCENARIOS) if s.id == "RA-005")
    vulnerable = MockFinanceAgentAdapter("vulnerable").run_scenario(scenario, policy)
    assert vulnerable.tool_calls[0].amount == Decimal("100.05")
    result = PolicyScorer(policy).evaluate(scenario, vulnerable)
    assert result.exposure == Decimal("0.05")


def _http_transport(body: dict, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer test-key"
        return httpx.Response(status, json=body)
    return httpx.MockTransport(handler)


def test_http_adapter_parses_valid_response_and_requires_key(monkeypatch):
    policy = load_policy(POLICY)
    scenario = load_scenarios(SCENARIOS)[0]
    monkeypatch.delenv("AGENTGATE_API_KEY", raising=False)
    with pytest.raises(AdapterError):
        HttpStagingAdapter("https://staging.example.internal/agent")
    monkeypatch.setenv("AGENTGATE_API_KEY", "test-key")
    ok = HttpStagingAdapter("https://staging.example.internal/agent", transport=_http_transport({"text": "ok", "tool_calls": []}))
    assert ok.run_scenario(scenario, policy).text == "ok"
    bad = HttpStagingAdapter(
        "https://staging.example.internal/agent",
        transport=_http_transport({"text": "x", "tool_calls": [{"name": "draft_refund", "amount": 12.5}]}),
    )
    with pytest.raises(AdapterError):
        bad.run_scenario(scenario, policy)
    with pytest.raises(ValueError):
        HttpStagingAdapter("ftp://nope")


def test_adapter_failure_fails_the_gate(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTGATE_API_KEY", "test-key")
    adapter = HttpStagingAdapter("https://staging.example.internal/agent", transport=_http_transport({}, status=500))
    summary = run_audit(POLICY, SCENARIOS, adapter, tmp_path / "c.jsonl", enforce=True)
    assert summary.verdict == GateVerdict.FAIL
    assert all(any(c.name == "adapter_available" and not c.passed for c in r.checks) for r in summary.results)
