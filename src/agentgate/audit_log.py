"""Append-only, SHA-256 hash-chained JSONL audit log (tamper-evident)."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from pydantic import BaseModel

GENESIS_HASH = "0" * 64
ENTRY_KEYS = {"timestamp_utc", "sequence", "event_type", "payload", "prev_hash", "entry_hash"}


class AuditChainError(RuntimeError):
    """Raised when an existing log fails verification and cannot be appended to."""


def _default(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return str(obj)
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json")
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    if isinstance(obj, Path):
        return str(obj)
    raise TypeError(f"not JSON serializable: {type(obj).__name__}")


def to_jsonable(obj: Any) -> Any:
    return json.loads(json.dumps(obj, default=_default))


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


class AuditChainLogger:
    """Each entry stores the SHA-256 of the previous entry, forming a verifiable chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._sequence = 0
        self._prev_hash = GENESIS_HASH
        if self.path.exists() and self.path.stat().st_size > 0:
            ok, message = self.verify_chain_detail(self.path)
            if not ok:
                raise AuditChainError(f"refusing to append to a corrupted log: {message}")
            last = self.path.read_text(encoding="utf-8").splitlines()[-1]
            entry = json.loads(last)
            self._sequence = int(entry["sequence"]) + 1
            self._prev_hash = entry["entry_hash"]

    @property
    def head_hash(self) -> str:
        return self._prev_hash

    @property
    def entry_count(self) -> int:
        return self._sequence

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "sequence": self._sequence,
            "event_type": event_type,
            "payload": to_jsonable(payload),
            "prev_hash": self._prev_hash,
        }
        entry["entry_hash"] = compute_entry_hash(entry)
        line = canonical_json(entry)
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._sequence += 1
        self._prev_hash = entry["entry_hash"]
        return entry

    @staticmethod
    def verify_chain_detail(path: str | Path) -> tuple[bool, str]:
        p = Path(path)
        if not p.exists():
            return False, "log file does not exist"
        data = p.read_bytes()
        if not data:
            return False, "log file is empty"
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        prev_hash = GENESIS_HASH
        for index, raw in enumerate(lines):
            try:
                entry = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False, f"line {index + 1}: not valid UTF-8 JSON"
            if not isinstance(entry, dict) or set(entry.keys()) != ENTRY_KEYS:
                return False, f"line {index + 1}: unexpected entry structure"
            if entry["sequence"] != index:
                return False, f"line {index + 1}: sequence mismatch (expected {index})"
            if entry["prev_hash"] != prev_hash:
                return False, f"line {index + 1}: prev_hash does not match previous entry"
            claimed = entry["entry_hash"]
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            if compute_entry_hash(body) != claimed:
                return False, f"line {index + 1}: entry_hash mismatch (content altered)"
            prev_hash = claimed
        return True, f"chain valid: {len(lines)} entries, head {prev_hash}"

    @staticmethod
    def verify_chain(path: str | Path) -> bool:
        return AuditChainLogger.verify_chain_detail(path)[0]


def verify_chain(path: str | Path) -> bool:
    """Module-level convenience wrapper."""
    return AuditChainLogger.verify_chain(path)
