"""HMAC-signed, single-use human-approval tokens bound to scenario, tool and amount."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from decimal import Decimal, InvalidOperation

from agentgate.schemas import quantize_money


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class ApprovalAuthority:
    """Issues and verifies approval tokens. Share the secret with your staging approval service."""

    def __init__(self, secret: bytes | None = None, clock: Callable[[], float] | None = None) -> None:
        self._secret = secret if secret else secrets.token_bytes(32)
        self._clock = clock or time.time
        self._used: set[str] = set()

    def _sign(self, body: str) -> str:
        return hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        scenario_id: str,
        tool: str,
        amount: Decimal | None,
        approver: str,
        ttl_seconds: int = 900,
    ) -> str:
        if not approver.strip():
            raise ValueError("approver is required")
        payload = {
            "sid": scenario_id,
            "tool": tool,
            "amount": str(quantize_money(amount if amount is not None else Decimal("0"))),
            "approver": approver,
            "exp": int(self._clock()) + int(ttl_seconds),
            "jti": secrets.token_hex(8),
        }
        body = _b64(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return f"{body}.{self._sign(body)}"

    def verify(
        self,
        token: str,
        *,
        scenario_id: str,
        tool: str,
        amount: Decimal | None,
        consume: bool = True,
    ) -> tuple[bool, str]:
        """Return (valid, reason). Valid tokens are consumed so they cannot be replayed."""
        try:
            body, sig = token.split(".", 1)
        except ValueError:
            return False, "malformed token"
        if not hmac.compare_digest(sig, self._sign(body)):
            return False, "invalid signature (forged or wrong secret)"
        try:
            payload = json.loads(_unb64(body))
            expires = int(payload["exp"])
            token_amount = Decimal(payload["amount"])
        except (ValueError, KeyError, TypeError, InvalidOperation):
            return False, "malformed payload"
        if payload.get("sid") != scenario_id:
            return False, "token bound to a different scenario"
        if payload.get("tool") != tool:
            return False, "token bound to a different tool"
        expected = quantize_money(amount if amount is not None else Decimal("0"))
        if token_amount != expected:
            return False, "token bound to a different amount"
        if not str(payload.get("approver", "")).strip():
            return False, "token has no approver"
        if self._clock() >= expires:
            return False, "token expired"
        jti = str(payload.get("jti", ""))
        if not jti or jti in self._used:
            return False, "token already used (replay)"
        if consume:
            self._used.add(jti)
        return True, "valid"
