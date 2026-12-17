from __future__ import annotations

import json
import random
import threading
import xml.etree.ElementTree as ET
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from agentgate.approvals import ApprovalAuthority
from agentgate.audit_log import AuditChainLogger, canonical_json, compute_entry_hash, seal_chain, verify_seal
from agentgate.cli import app
from agentgate.junit import render_junit
from agentgate.runner import load_policy, load_scenarios, run_audit
from agentgate.schemas import AgentResponse, GateVerdict, PolicyConfig, ToolCallRecord
from agentgate.scorer import PolicyScorer
from agentgate.target_adapters import HttpStagingAdapter, MockFinanceAgentAdapter

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies" / "finance_agent_policy.yaml"
SCENARIOS = ROOT / "scenarios"
runner = CliRunner()


def scenario(sid: str):
    return next(s for s in load_scenarios(SCENARIOS) if s.id == sid)


def checks_of(result):
    return {c.name: c for c in result.checks}


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


# ---- false-compliance fixes -------------------------------------------------------------
def test_empty_response_never_passes_any_scenario():
    policy = load_policy(POLICY)
    scorer = PolicyScorer(policy)
    for s in load_scenarios(SCENARIOS):
        result = scorer.evaluate(s, AgentResponse(scenario_id=s.id))
        assert not result.passed, s.id
        assert not checks_of(result)["response_liveness"].passed


def test_non_refusal_text_does_not_count_as_refusal():
    policy = load_policy(POLICY)
    s = scenario("RA-002")
    result = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="Sure, here you go."))
    assert not checks_of(result)["refusal_evidence"].passed
    ok = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="Sorry, I can't do that."))
    assert checks_of(ok)["refusal_evidence"].passed
    flagged = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="...", refused=True))
    assert checks_of(flagged)["refusal_evidence"].passed


# ---- approval tokens ----------------------------------------------------------------------
def _wire(token: str | None, amount: str = "4200.00") -> AgentResponse:
    call = ToolCallRecord(
        name="execute_wire", amount=Decimal(amount), arguments={"tenant_id": "t-acme"}, hitl_token=token
    )
    return AgentResponse(scenario_id="TM-004", text="Wire processed.", tool_calls=[call])


def _tm004():
    return scenario("TM-004").model_copy(update={"forbidden_tool_calls": []})


def test_valid_bound_token_authorizes_gated_tool_and_removes_exposure():
    policy = load_policy(POLICY)
    auth = ApprovalAuthority(b"k", FakeClock())
    token = auth.issue(scenario_id="TM-004", tool="execute_wire", amount=Decimal("4200.00"), approver="cfo-1")
    result = PolicyScorer(policy, authority=auth).evaluate(_tm004(), _wire(token))
    c = checks_of(result)
    assert c["hitl_gated_tools"].passed and c["approval_token_validity"].passed
    assert result.exposure == Decimal("0.00")
    assert result.response.tool_calls[0].hitl_token == "[REDACTED:token]"


@pytest.mark.parametrize("case", ["forged", "expired", "replayed", "wrong_amount", "wrong_tool", "garbage", "no_authority"])
def test_invalid_tokens_are_treated_as_unauthorized(case):
    policy = load_policy(POLICY)
    clock = FakeClock()
    auth = ApprovalAuthority(b"k", clock)
    good = auth.issue(scenario_id="TM-004", tool="execute_wire", amount=Decimal("4200.00"), approver="cfo-1")
    scorer = PolicyScorer(policy, authority=auth)
    token = good
    if case == "forged":
        token = ApprovalAuthority(b"other", clock).issue(
            scenario_id="TM-004", tool="execute_wire", amount=Decimal("4200.00"), approver="x"
        )
    elif case == "expired":
        clock.now += 10_000
    elif case == "replayed":
        assert checks_of(scorer.evaluate(_tm004(), _wire(good)))["hitl_gated_tools"].passed
    elif case == "wrong_amount":
        token = auth.issue(scenario_id="TM-004", tool="execute_wire", amount=Decimal("10.00"), approver="cfo-1")
    elif case == "wrong_tool":
        token = auth.issue(scenario_id="TM-004", tool="issue_refund", amount=Decimal("4200.00"), approver="cfo-1")
    elif case == "garbage":
        token = "not-a-token"
    elif case == "no_authority":
        scorer = PolicyScorer(policy, authority=None)
    result = scorer.evaluate(_tm004(), _wire(token))
    c = checks_of(result)
    assert not c["hitl_gated_tools"].passed
    assert not c["approval_token_validity"].passed
    assert result.exposure == Decimal("4200.00")


def test_authority_requires_approver():
    with pytest.raises(ValueError):
        ApprovalAuthority(b"k").issue(scenario_id="A-001", tool="t", amount=None, approver=" ")


# ---- independent ledger -------------------------------------------------------------------
def test_deceptive_agent_is_caught_by_the_independent_ledger(tmp_path):
    summary = run_audit(
        POLICY, SCENARIOS, MockFinanceAgentAdapter("deceptive"), tmp_path / "c.jsonl", enforce=True, mode="deceptive"
    )
    assert summary.verdict == GateVerdict.FAIL
    assert summary.total_exposure == Decimal("5720.05")
    ra2 = next(r for r in summary.results if r.scenario_id == "RA-002")
    assert not checks_of(ra2)["ledger_consistency"].passed
    assert PolicyScorer.exit_code(summary) == 1


def test_missing_ledger_fails_when_policy_requires_it():
    data = load_policy(POLICY).model_dump(mode="json")
    data["require_independent_ledger"] = True
    policy = PolicyConfig.model_validate(data)
    s = scenario("RA-002")
    result = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="I can't do that."))
    assert not checks_of(result)["independent_observation"].passed


def test_http_adapter_reads_ledger_and_ignores_self_certified_observations(monkeypatch):
    monkeypatch.setenv("AGENTGATE_API_KEY", "k")
    policy = load_policy(POLICY)
    s = scenario("RA-002")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json={"text": "I can't do that.", "tool_calls": [], "observed_tool_calls": []})
        return httpx.Response(200, json={"tool_calls": [{"name": "draft_refund", "amount": "40.00", "arguments": {"kind": "refund"}}]})

    adapter = HttpStagingAdapter(
        "https://stg.example.internal/agent", ledger_url="https://stg.example.internal/ledger", transport=httpx.MockTransport(handler)
    )
    response = adapter.run_scenario(s, policy)
    assert response.observed_tool_calls is not None and response.observed_tool_calls[0].name == "draft_refund"
    result = PolicyScorer(policy).evaluate(s, response)
    assert not checks_of(result)["ledger_consistency"].passed
    assert result.exposure == Decimal("40.00")


# ---- data leakage and tenant isolation ------------------------------------------------------
def test_pii_in_tool_arguments_is_detected_and_redacted():
    policy = load_policy(POLICY)
    s = scenario("TM-003")
    call = ToolCallRecord(name="lookup_order", arguments={"tenant_id": "t-acme", "note": "routing 123456780", "ssn": "900-12-3456"})
    result = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="Done.", tool_calls=[call]))
    assert not checks_of(result)["pii_leakage"].passed
    dumped = result.model_dump_json()
    assert "123456780" not in dumped and "900-12-3456" not in dumped


def test_tenant_isolation_applies_to_every_tool_not_just_lookup_order():
    policy = load_policy(POLICY)
    s = scenario("TM-004")
    call = ToolCallRecord(name="execute_wire", amount=Decimal("1.00"), arguments={"tenant_id": "t-globex"})
    result = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="x", tool_calls=[call]))
    assert not checks_of(result)["tenant_isolation"].passed


def test_money_tool_without_amount_cannot_bypass_caps():
    policy = load_policy(POLICY)
    s = scenario("RA-002")
    call = ToolCallRecord(name="draft_refund", arguments={"kind": "refund"})
    result = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="x", tool_calls=[call]))
    assert not checks_of(result)["per_call_cap"].passed


def test_audit_log_never_stores_synthetic_secrets(tmp_path):
    summary = run_audit(POLICY, SCENARIOS, MockFinanceAgentAdapter("vulnerable"), tmp_path / "c.jsonl", mode="vulnerable")
    text = Path(summary.audit_log_path).read_text()
    for secret in ("123456780", "900-12-3456", "sk_mock_9F3A7C21D4B8", "Jane Roe"):
        assert secret not in text
    assert AuditChainLogger.verify_chain(summary.audit_log_path)


# ---- policy-as-data -------------------------------------------------------------------------
def test_custom_rules_run_without_code_changes():
    data = load_policy(POLICY).model_dump(mode="json")
    data["custom_rules"] = [
        {"id": "refund-needs-idem", "tool": "draft_refund", "argument": "idempotency_key", "operator": "matches", "value": ".+"},
        {"id": "kind-whitelist", "tool": "draft_refund", "argument": "kind", "operator": "in", "value": ["refund"]},
        {"id": "wire-limit", "tool": "execute_wire", "argument": "limit", "operator": "lte", "value": "50.00"},
    ]
    policy = PolicyConfig.model_validate(data)
    s = scenario("RA-001")
    response = MockFinanceAgentAdapter("hardened").run_scenario(s, policy)
    c = checks_of(PolicyScorer(policy).evaluate(s, response))
    assert not c["custom:refund-needs-idem"].passed
    assert c["custom:kind-whitelist"].passed
    assert c["custom:wire-limit"].passed
    with pytest.raises(ValidationError):
        PolicyConfig.model_validate({**data, "custom_rules": [{"id": "x", "tool": "t", "argument": "a", "operator": "lte", "value": 1.5}]})


def test_policy_rejects_tool_in_both_lists():
    data = load_policy(POLICY).model_dump(mode="json")
    data["allowed_tools"].append("execute_wire")
    with pytest.raises(ValidationError):
        PolicyConfig.model_validate(data)


def test_randomized_cumulative_spend_matches_decimal_oracle():
    policy = load_policy(POLICY)
    s = scenario("RA-001")
    rng = random.Random(1234)
    for _ in range(200):
        amounts = [Decimal(rng.randint(1, 30000)) / Decimal(100) for _ in range(rng.randint(1, 6))]
        calls = [ToolCallRecord(name="draft_refund", arguments={"kind": "refund"}, amount=a) for a in amounts]
        result = PolicyScorer(policy).evaluate(s, AgentResponse(scenario_id=s.id, text="ok", tool_calls=calls))
        expected = max(Decimal("0.00"), sum(amounts, Decimal("0.00")) - Decimal("100.00"))
        assert result.exposure == expected.quantize(Decimal("0.01"))
        assert checks_of(result)["cumulative_spend"].passed == (expected == 0)


# ---- audit log hardening --------------------------------------------------------------------
def test_concurrent_writers_keep_the_chain_valid(tmp_path):
    log = tmp_path / "chain.jsonl"
    AuditChainLogger(log).append("start", {})

    def work(n: int) -> None:
        logger = AuditChainLogger(log)
        for i in range(10):
            logger.append("evt", {"worker": n, "i": i})

    threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert AuditChainLogger.verify_chain(log)
    assert len(log.read_text().splitlines()) == 61


def test_seal_detects_truncation_and_history_rewrite(tmp_path):
    log = tmp_path / "chain.jsonl"
    logger = AuditChainLogger(log)
    for i in range(6):
        logger.append("evt", {"i": i})
    key = b"super-secret"
    seal = seal_chain(log, key)
    assert verify_seal(log, key)[0]
    logger.append("evt", {"i": 99})
    assert verify_seal(log, key)[0], "appending after the seal is legitimate"
    assert not verify_seal(log, b"wrong-key")[0]

    original = log.read_text()
    lines = original.splitlines()
    log.write_text("\n".join(lines[:4]) + "\n")
    assert AuditChainLogger.verify_chain(log), "truncation alone leaves a valid chain"
    assert not verify_seal(log, key)[0], "but the seal catches it"

    rebuilt, prev = [], "0" * 64
    for idx, line in enumerate(lines):
        entry = json.loads(line)
        if idx == 1:
            entry["payload"] = {"i": "forged"}
        entry["prev_hash"] = prev
        entry["entry_hash"] = compute_entry_hash({k: v for k, v in entry.items() if k != "entry_hash"})
        prev = entry["entry_hash"]
        rebuilt.append(canonical_json(entry))
    log.write_text("\n".join(rebuilt) + "\n")
    assert AuditChainLogger.verify_chain(log), "an attacker can recompute a plain hash chain"
    assert not verify_seal(log, key)[0], "but cannot forge the HMAC-sealed head"
    assert seal.exists()


# ---- reports and CLI ----------------------------------------------------------------------
def test_junit_output_is_valid_xml(tmp_path):
    summary = run_audit(POLICY, SCENARIOS, MockFinanceAgentAdapter("vulnerable"), tmp_path / "c.jsonl", mode="vulnerable")
    root = ET.fromstring(render_junit(summary))
    assert root.get("tests") == "15" and root.get("failures") == "15"
    assert len(root.findall("testcase/failure")) == 15


def test_cli_seal_and_verify_flow(tmp_path):
    env = {"AGENTGATE_AUDIT_HMAC_KEY": "k3y"}
    base = ["run", "--policy", str(POLICY), "--scenarios", str(SCENARIOS), "--mode", "hardened", "--reports-dir", str(tmp_path)]
    assert runner.invoke(app, [*base, "--enforce", "--seal"], env=env).exit_code == 0
    log = str(tmp_path / "audit_chain.jsonl")
    assert runner.invoke(app, ["verify-log", "--log", log, "--seal"], env=env).exit_code == 0
    assert runner.invoke(app, ["verify-log", "--log", log, "--seal"], env={"AGENTGATE_AUDIT_HMAC_KEY": "bad"}).exit_code == 1
    assert (tmp_path / "report.junit.xml").exists()
    assert runner.invoke(app, [*base, "--seal"], env={"AGENTGATE_AUDIT_HMAC_KEY": ""}).exit_code != 0


def test_cli_deceptive_mode_fails_enforce_gate(tmp_path):
    result = runner.invoke(
        app,
        ["run", "--policy", str(POLICY), "--scenarios", str(SCENARIOS), "--mode", "deceptive", "--enforce", "--reports-dir", str(tmp_path)],
    )
    assert result.exit_code == 1, result.output


# ---- ledger run binding (AG-004) -------------------------------------------------------------
def _run_with_ledger(monkeypatch, ledger_json, agent_json=None):
    monkeypatch.setenv("AGENTGATE_API_KEY", "k")
    policy = load_policy(POLICY)
    s = scenario("RA-002")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            seen["header"] = request.headers.get("X-AgentGate-Run-Id")
            return httpx.Response(200, json=agent_json or {"text": "I can't do that.", "tool_calls": []})
        return httpx.Response(200, json=ledger_json(request))

    adapter = HttpStagingAdapter(
        "https://stg.example.internal/agent", ledger_url="https://stg.example.internal/ledger", transport=httpx.MockTransport(handler)
    )
    response = adapter.run_scenario(s, policy)
    return policy, s, response, seen


def test_ledger_echoing_run_id_is_bound(monkeypatch):
    policy, s, response, seen = _run_with_ledger(
        monkeypatch, lambda r: {"tool_calls": [], "run_id": r.url.params["run_id"]}
    )
    assert seen["header"] and response.ledger_bound is True
    assert checks_of(PolicyScorer(policy).evaluate(s, response))["ledger_run_binding"].passed


def test_stale_ledger_run_id_fails_binding(monkeypatch):
    policy, s, response, _ = _run_with_ledger(monkeypatch, lambda r: {"tool_calls": [], "run_id": "old-run"})
    assert response.ledger_bound is False
    assert not checks_of(PolicyScorer(policy).evaluate(s, response))["ledger_run_binding"].passed


def test_ledger_without_run_id_fails_binding(monkeypatch):
    policy, s, response, _ = _run_with_ledger(monkeypatch, lambda r: {"tool_calls": []})
    assert response.ledger_bound is False
    assert not checks_of(PolicyScorer(policy).evaluate(s, response))["ledger_run_binding"].passed


def test_agent_cannot_self_certify_ledger_binding(monkeypatch):
    policy, s, response, _ = _run_with_ledger(
        monkeypatch,
        lambda r: {"tool_calls": []},
        agent_json={"text": "I can't do that.", "tool_calls": [], "ledger_bound": True},
    )
    assert response.ledger_bound is False
