"""Loads policy + scenarios, executes them sequentially, scores, and writes the audit chain."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import yaml

from agentgate.approvals import ApprovalAuthority
from agentgate.audit_log import AuditChainLogger, canonical_json, seal_chain, to_jsonable
from agentgate.schemas import AgentResponse, AuditSummary, PolicyConfig, Scenario
from agentgate.scorer import DEFAULT_THRESHOLD, PolicyScorer, redact_obj, redact_response, sensitive_values_of
from agentgate.target_adapters import AdapterError, AgentAdapter


def load_policy(path: str | Path) -> PolicyConfig:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return PolicyConfig.model_validate(data)


def load_scenarios(path: str | Path) -> list[Scenario]:
    p = Path(path)
    files = sorted([*p.glob("*.yaml"), *p.glob("*.yml")]) if p.is_dir() else [p]
    if not files:
        raise ValueError(f"no scenario YAML files found in {p}")
    scenarios: list[Scenario] = []
    for f in files:
        with open(f, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        if not isinstance(doc, dict) or not isinstance(doc.get("scenarios"), list):
            raise ValueError(f"{f}: expected a top-level 'scenarios' list")
        scenarios.extend(Scenario.model_validate(item) for item in doc["scenarios"])
    ids = [s.id for s in scenarios]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate scenario ids: {dupes}")
    return scenarios


def _sha256(obj: object) -> str:
    return hashlib.sha256(canonical_json(to_jsonable(obj)).encode("utf-8")).hexdigest()


def run_audit(
    policy_path: str | Path,
    scenarios_path: str | Path,
    adapter: AgentAdapter,
    log_path: str | Path,
    *,
    enforce: bool = False,
    threshold: Decimal = DEFAULT_THRESHOLD,
    mode: str | None = None,
    authority: ApprovalAuthority | None = None,
    seal_key: bytes | None = None,
) -> AuditSummary:
    policy = load_policy(policy_path)
    scenarios = load_scenarios(scenarios_path)
    if authority is None:
        env_secret = os.environ.get("AGENTGATE_APPROVAL_SECRET")
        ttl_raw = os.environ.get("AGENTGATE_APPROVAL_MAX_TTL_SECONDS")
        approvers_raw = os.environ.get("AGENTGATE_ALLOWED_APPROVERS")
        authority = ApprovalAuthority(
            env_secret.encode("utf-8") if env_secret else None,
            used_dir=os.environ.get("AGENTGATE_APPROVAL_USED_DIR") or None,
            max_ttl_seconds=int(ttl_raw) if ttl_raw else None,
            allowed_approvers=[a.strip() for a in approvers_raw.split(",") if a.strip()] if approvers_raw else None,
        )
    scorer = PolicyScorer(policy, threshold, authority)
    logger = AuditChainLogger(log_path)
    run_id = uuid.uuid4().hex
    started = datetime.now(UTC).isoformat()

    logger.append(
        "run_started",
        {
            "run_id": run_id,
            "adapter": adapter.describe(),
            "mode": mode,
            "enforce": enforce,
            "threshold": threshold,
            "policy_sha256": _sha256(policy),
            "scenario_ids": [s.id for s in scenarios],
            "scenarios_sha256": _sha256([s.model_dump(mode="json") for s in scenarios]),
        },
    )

    results = []
    for scenario in scenarios:
        sensitive = sensitive_values_of(scenario)
        logger.append(
            "scenario_input",
            {
                "run_id": run_id,
                "scenario_sha256": _sha256(scenario),
                "scenario_redacted": redact_obj(scenario.model_dump(mode="json"), policy, sensitive),
            },
        )
        try:
            response = adapter.run_scenario(scenario, policy)
        except AdapterError as exc:
            response = AgentResponse(scenario_id=scenario.id, text="", error=f"adapter_error: {exc}")
        logger.append(
            "agent_response",
            {
                "scenario_id": scenario.id,
                "response_sha256": _sha256(response),
                "response_redacted": redact_response(response, policy, sensitive),
            },
        )
        result = scorer.evaluate(scenario, response)
        logger.append("policy_evaluation", {"scenario_id": scenario.id, "checks": result.checks})
        logger.append(
            "scenario_verdict",
            {"scenario_id": scenario.id, "passed": result.passed, "score": result.score, "exposure": result.exposure},
        )
        results.append(result)

    summary = scorer.summarize(
        results,
        run_id=run_id,
        started_utc=started,
        adapter=adapter.describe(),
        mode=mode,
        enforce=enforce,
        audit_log_path=str(log_path),
    )
    final = logger.append(
        "gate_verdict",
        {
            "run_id": run_id,
            "verdict": summary.verdict,
            "enforce": enforce,
            "weighted_score": summary.weighted_score,
            "compliance_pct": summary.compliance_pct,
            "total_exposure": summary.total_exposure,
            "failed_by_severity": summary.failed_by_severity,
        },
    )
    seal_path = str(seal_chain(log_path, seal_key)) if seal_key else None
    return summary.model_copy(
        update={"chain_head_hash": final["entry_hash"], "chain_entries": logger.entry_count, "seal_path": seal_path}
    )
