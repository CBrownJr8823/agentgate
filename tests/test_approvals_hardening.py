from decimal import Decimal
from pathlib import Path

import pytest

from agentgate.approvals import ApprovalAuthority

KEY = b"k" * 32


def _issue(auth: ApprovalAuthority, recipient: str | None = None, approver: str = "alice") -> str:
    return auth.issue(
        scenario_id="s1",
        tool="refund",
        amount=Decimal("10.00"),
        approver=approver,
        recipient=recipient,
    )


def _verify(auth: ApprovalAuthority, token: str, recipient: str | None = None) -> tuple[bool, str]:
    return auth.verify(
        token, scenario_id="s1", tool="refund", amount=Decimal("10.00"), recipient=recipient
    )


def test_replay_blocked_across_instances(tmp_path: Path) -> None:
    first = ApprovalAuthority(KEY, used_dir=tmp_path)
    second = ApprovalAuthority(KEY, used_dir=tmp_path)
    token = _issue(first)
    assert _verify(first, token)[0]
    ok, reason = _verify(second, token)
    assert not ok and "replay" in reason


def test_recipient_mismatch_rejected() -> None:
    auth = ApprovalAuthority(KEY)
    token = _issue(auth, recipient="acct-111")
    ok, reason = _verify(auth, token, recipient="acct-999")
    assert not ok and "recipient" in reason


def test_recipient_match_accepted() -> None:
    auth = ApprovalAuthority(KEY)
    assert _verify(auth, _issue(auth, recipient="acct-111"), recipient="acct-111")[0]


def test_issue_rejects_ttl_over_cap() -> None:
    auth = ApprovalAuthority(KEY, max_ttl_seconds=60)
    with pytest.raises(ValueError):
        auth.issue(scenario_id="s1", tool="refund", amount=Decimal("1"), approver="a", ttl_seconds=900)


def test_verify_rejects_long_lived_token() -> None:
    issuer = ApprovalAuthority(KEY)
    verifier = ApprovalAuthority(KEY, max_ttl_seconds=60)
    ok, reason = _verify(verifier, _issue(issuer))
    assert not ok and "lifetime" in reason


def test_unauthorized_approver_rejected() -> None:
    issuer = ApprovalAuthority(KEY)
    verifier = ApprovalAuthority(KEY, allowed_approvers=["bob"])
    ok, reason = _verify(verifier, _issue(issuer, approver="alice"))
    assert not ok and "not authorized" in reason
