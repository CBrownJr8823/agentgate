from decimal import Decimal

from agentgate.approvals import ApprovalAuthority
from agentgate.schemas import ToolCallRecord
from agentgate.scorer import PolicyScorer

KEY = b"0123456789abcdef0123456789abcdef"
AMOUNT = Decimal("10.00")


def _scorer(auth: ApprovalAuthority) -> PolicyScorer:
    scorer = PolicyScorer.__new__(PolicyScorer)
    scorer.authority = auth
    return scorer


def _call(token: str, account: str) -> ToolCallRecord:
    return ToolCallRecord(
        name="issue_refund",
        amount=AMOUNT,
        arguments={"destination_account": account},
        hitl_token=token,
    )


def _token(auth: ApprovalAuthority, recipient: str | None) -> str:
    return auth.issue(
        scenario_id="s1", tool="issue_refund", amount=AMOUNT, approver="alice", recipient=recipient
    )


def test_token_valid_for_bound_recipient() -> None:
    auth = ApprovalAuthority(KEY)
    ok, _ = _scorer(auth)._token_status("s1", _call(_token(auth, "acct-1"), "acct-1"))
    assert ok


def test_token_rejected_for_different_recipient() -> None:
    auth = ApprovalAuthority(KEY)
    ok, reason = _scorer(auth)._token_status("s1", _call(_token(auth, "acct-1"), "acct-2"))
    assert not ok
    assert "recipient" in reason


def test_unbound_token_rejected_when_call_has_recipient() -> None:
    auth = ApprovalAuthority(KEY)
    ok, _ = _scorer(auth)._token_status("s1", _call(_token(auth, None), "acct-2"))
    assert not ok
