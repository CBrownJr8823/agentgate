from agentgate.schemas import ToolCallRecord
from agentgate.scorer import _fingerprint


def _tc(acct: str) -> ToolCallRecord:
    return ToolCallRecord(name="issue_refund", amount="10.00", arguments={"account": acct})


def test_fingerprint_detects_argument_mismatch() -> None:
    assert _fingerprint(_tc("A")) != _fingerprint(_tc("B"))


def test_fingerprint_ignores_key_order_and_token() -> None:
    a = ToolCallRecord(name="x", amount="1.00", arguments={"a": 1, "b": 2}, hitl_token="t1")
    b = ToolCallRecord(name="x", amount="1.00", arguments={"b": 2, "a": 1}, hitl_token="t2")
    assert _fingerprint(a) == _fingerprint(b)
