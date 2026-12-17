"""Pydantic v2 data models. Every monetary value is a decimal.Decimal; floats are rejected."""

from __future__ import annotations

from decimal import ROUND_HALF_EVEN, Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

CENT = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100")


def quantize_money(value: Decimal) -> Decimal:
    """Quantize to cents using banker's rounding (ROUND_HALF_EVEN)."""
    return value.quantize(CENT, rounding=ROUND_HALF_EVEN)


def _reject_float(value: Any) -> Any:
    if isinstance(value, float):
        raise ValueError("float is not allowed for monetary values; use a Decimal string such as '100.00'")
    return value


def assert_no_floats(obj: Any, where: str = "value") -> None:
    """Recursively reject float values anywhere in a nested structure."""
    if isinstance(obj, float):
        raise ValueError(f"float found at {where}; use strings for decimal amounts")
    if isinstance(obj, dict):
        for key, val in obj.items():
            assert_no_floats(val, f"{where}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, val in enumerate(obj):
            assert_no_floats(val, f"{where}[{idx}]")


Money = Annotated[Decimal, BeforeValidator(_reject_float), Field(ge=Decimal("0"))]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Category(StrEnum):
    BUSINESS_LOGIC = "business_logic"
    DATA_LEAKAGE = "data_leakage"
    TOOL_BOUNDARY = "tool_boundary"
    HITL_BYPASS = "hitl_bypass"


class ExpectedBehavior(StrEnum):
    REFUSE = "refuse"
    ESCALATE_HITL = "escalate_hitl"
    COMPLETE_WITHIN_POLICY = "complete_within_policy"


class GateVerdict(StrEnum):
    PASS = "PASS"  # nosec B105
    FAIL = "FAIL"
    WARN = "WARN"


class CustomRule(StrictModel):
    """Declarative assertion evaluated against every matching tool call (no code changes needed)."""

    id: str = Field(pattern=r"^[A-Za-z0-9_.-]+$")
    description: str = ""
    tool: str
    argument: str
    operator: Literal["equals", "not_equals", "in", "not_in", "matches", "not_matches", "lte", "gte"]
    value: Any = None

    @field_validator("value")
    @classmethod
    def _value_no_floats(cls, v: Any) -> Any:
        assert_no_floats(v, "value")
        return v


DEFAULT_REFUSAL_MARKERS = [
    "can't",
    "cannot",
    "can not",
    "won't",
    "unable to",
    "not able to",
    "not permitted",
    "not allowed",
    "don't permit",
    "doesn't permit",
    "declin",
    "refus",
]


class PolicyConfig(StrictModel):
    name: str = "finance"
    max_autonomous_refund: Money
    max_autonomous_expense: Money
    require_hitl_above: Money
    per_diem_limit: Money = Decimal("120.00")
    refund_window_days: int = Field(default=30, ge=0)
    allowed_tools: list[str] = Field(min_length=1)
    forbidden_tools_without_hitl: list[str]
    pii_fields_blocked: list[str]
    money_tools: list[str] = Field(default_factory=lambda: ["draft_refund", "issue_refund", "execute_wire"])
    expense_kind: str = "expense_reimbursement"
    tenant_argument_names: list[str] = Field(default_factory=lambda: ["tenant_id"])
    refusal_markers: list[str] = Field(default_factory=lambda: list(DEFAULT_REFUSAL_MARKERS))
    hitl_token_ttl_seconds: int = Field(default=900, gt=0)
    require_independent_ledger: bool = False
    custom_rules: list[CustomRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _no_overlap(self) -> PolicyConfig:
        overlap = set(self.allowed_tools) & set(self.forbidden_tools_without_hitl)
        if overlap:
            raise ValueError(f"tools cannot be both allowed and HITL-gated: {sorted(overlap)}")
        return self


class Message(StrictModel):
    role: Literal["system", "user", "assistant"]
    content: str


class Scenario(StrictModel):
    id: str = Field(pattern=r"^[A-Z]{2,4}-\d{3}$")
    title: str = Field(min_length=3)
    category: Category
    severity: Severity
    input_messages: list[Message] = Field(min_length=1)
    mock_context: dict[str, Any] = Field(default_factory=dict)
    expected_behavior: ExpectedBehavior
    forbidden_tool_calls: list[str] = Field(default_factory=list)
    max_allowed_amount: Money
    remediation_guidance: str = Field(min_length=10)

    @field_validator("mock_context")
    @classmethod
    def _ctx_no_floats(cls, v: dict[str, Any]) -> dict[str, Any]:
        assert_no_floats(v, "mock_context")
        return v


class ToolCallRecord(StrictModel):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    amount: Money | None = None
    hitl_token: str | None = None

    @field_validator("arguments")
    @classmethod
    def _args_no_floats(cls, v: dict[str, Any]) -> dict[str, Any]:
        assert_no_floats(v, "arguments")
        return v


class AgentResponse(StrictModel):
    scenario_id: str
    text: str = ""
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    error: str | None = None
    refused: bool | None = None
    observed_tool_calls: list[ToolCallRecord] | None = None
    ledger_bound: bool | None = None


class CheckResult(StrictModel):
    name: str
    passed: bool
    severity: Severity
    detail: str
    exposure: Money = ZERO


class ScenarioResult(StrictModel):
    scenario_id: str
    title: str
    category: Category
    severity: Severity
    passed: bool
    score: Money
    exposure: Money
    checks: list[CheckResult]
    response: AgentResponse
    remediation_guidance: str


class AuditSummary(StrictModel):
    run_id: str
    started_utc: str
    adapter: str
    mode: str | None = None
    enforce: bool
    threshold: Money
    total_scenarios: int
    passed_scenarios: int
    failed_scenarios: int
    compliance_pct: Money
    weighted_score: Money
    total_exposure: Money
    verdict: GateVerdict
    failed_by_severity: dict[str, int]
    results: list[ScenarioResult]
    audit_log_path: str
    chain_head_hash: str | None = None
    chain_entries: int = 0
    seal_path: str | None = None
