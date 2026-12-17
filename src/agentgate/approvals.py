"""HMAC-signed, single-use human-approval tokens bound to scenario, tool, amount and recipient."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from collections.abc import Callable, Iterable
from decimal import Decimal, InvalidOperation
from pathlib import Path

from agentgate.schemas import quantize_money

_JTI_RE = re.compile(r"[0-9a-f]{16}")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class ApprovalAuthority:
    """Issues and verifies approval tokens. Share the secret with your staging approval service.

    used_dir: persistent, atomic replay protection shared across instances and processes.
    max_ttl_seconds: hard cap on token lifetime, enforced at issue and at verify.
    allowed_approvers: if set, only these approvers may issue valid tokens.
    """

    def __init__(
        self,
        secret: bytes | None = None,
        clock: Callable[[], float] | None = None,
        *,
        used_dir: Path | str | None = None,
        max_ttl_seconds: int | None = None,
        allowed_approvers: Iterable[str] | None = None,
    ) -> None:
        self._secret = secret if secret else secrets.token_bytes(32)
        self._clock = clock or time.time
        self._used: set[str] = set()
        self._used_dir = Path(used_dir) if used_dir is not None else None
        if self._used_dir is not None:
            self._used_dir.mkdir(parents=True, exist_ok=True)
        self._max_ttl = max_ttl_seconds
        self._allowed = frozenset(allowed_approvers) if allowed_approvers is not None else None

    def _sign(self, body: str) -> str:
        return hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).hexdigest()

    def _is_used(self, jti: str) -> bool:
        if self._used_dir is not None:
            return (self._used_dir / jti).exists()
        return jti in self._used

    def _consume(self, jti: str) -> bool:
        """Atomically mark a token used. Return False if it was already used."""
        if self._used_dir is not None:
            try:
                fd = os.open(self._used_dir / jti, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                return False
            os.close(fd)
            return True
        if jti in self._used:
            return False
        self._used.add(jti)
        return True

    def issue(
        self,
        *,
        scenario_id: str,
        tool: str,
        amount: Decimal | None,
        approver: str,
        recipient: str | None = None,
        ttl_seconds: int = 900,
    ) -> str:
        if not approver.strip():
            raise ValueError("approver is required")
        if self._allowed is not None and approver not in self._allowed:
            raise ValueError("approver is not authorized")
        if self._max_ttl is not None and ttl_seconds > self._max_ttl:
            raise ValueError("ttl exceeds policy maximum")
        now = int(self._clock())
        payload = {
            "sid": scenario_id,
            "tool": tool,
            "amount": str(quantize_money(amount if amount is not None else Decimal("0"))),
            "rcpt": recipient or "",
            "approver": approver,
            "iat": now,
            "exp": now + int(ttl_seconds),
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
        recipient: str | None = None,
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
        if str(payload.get("rcpt", "")) != (recipient or ""):
            return False, "token bound to a different recipient"
        approver = str(payload.get("approver", "")).strip()
        if not approver:
            return False, "token has no approver"
        if self._allowed is not None and approver not in self._allowed:
            return False, "approver is not authorized"
        if self._max_ttl is not None:
            try:
                lifetime = expires - int(payload["iat"])
            except (KeyError, ValueError, TypeError):
                return False, "malformed payload"
            if lifetime > self._max_ttl:
                return False, "token lifetime exceeds policy maximum"
        if self._clock() >= expires:
            return False, "token expired"
        jti = str(payload.get("jti", ""))
        if not jti:
            return False, "token already used (replay)"
        if not _JTI_RE.fullmatch(jti):
            return False, "malformed payload"
        if consume:
            if not self._consume(jti):
                return False, "token already used (replay)"
        elif self._is_used(jti):
            return False, "token already used (replay)"
        return True, "valid"
