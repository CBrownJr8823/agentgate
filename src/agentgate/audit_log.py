"""Append-only, SHA-256 hash-chained JSONL audit log (tamper-evident) with locking and HMAC sealing."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from pydantic import BaseModel

GENESIS_HASH = "0" * 64
ENTRY_KEYS = {"timestamp_utc", "sequence", "event_type", "payload", "prev_hash", "entry_hash"}


class AuditChainError(RuntimeError):
    """Raised when an existing log fails verification and cannot be appended to or sealed."""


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


@contextmanager
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process advisory lock (POSIX flock). On platforms without fcntl this is a no-op."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as fh:
        try:
            import fcntl
        except ImportError:  # pragma: no cover - non-POSIX platforms
            yield
            return
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class AuditChainLogger:
    """Each entry stores the SHA-256 of the previous entry, forming a verifiable chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        self._sequence = 0
        self._prev_hash = GENESIS_HASH
        with _exclusive_lock(self._lock_path):
            if self.path.exists() and self.path.stat().st_size > 0:
                ok, message = self.verify_chain_detail(self.path)
                if not ok:
                    raise AuditChainError(f"refusing to append to a corrupted log: {message}")
                self._load_tail()

    def _load_tail(self) -> None:
        if not self.path.exists() or self.path.stat().st_size == 0:
            self._sequence, self._prev_hash = 0, GENESIS_HASH
            return
        last = self.path.read_bytes().rstrip(b"\n").split(b"\n")[-1]
        entry = json.loads(last.decode("utf-8"))
        self._sequence = int(entry["sequence"]) + 1
        self._prev_hash = entry["entry_hash"]

    @property
    def head_hash(self) -> str:
        return self._prev_hash

    @property
    def entry_count(self) -> int:
        return self._sequence

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with _exclusive_lock(self._lock_path):
            self._load_tail()  # pick up entries written by other processes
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


# ---- HMAC sealing: detects truncation and full-chain rewrites by anyone without the key ----------


def default_seal_path(log_path: str | Path) -> Path:
    p = Path(log_path)
    return p.with_name(p.name + ".seal.json")


def _seal_mac(key: bytes, body: dict[str, Any]) -> str:
    return hmac.new(key, canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()


def seal_chain(log_path: str | Path, key: bytes, seal_path: str | Path | None = None) -> Path:
    """Write an HMAC-signed checkpoint of the chain head. Store the key outside the log host."""
    if not key:
        raise ValueError("seal key must not be empty")
    ok, message = AuditChainLogger.verify_chain_detail(log_path)
    if not ok:
        raise AuditChainError(f"cannot seal an invalid chain: {message}")
    lines = Path(log_path).read_bytes().rstrip(b"\n").split(b"\n")
    head = json.loads(lines[-1].decode("utf-8"))["entry_hash"]
    body = {
        "log": Path(log_path).name,
        "entries": len(lines),
        "head_hash": head,
        "sealed_utc": datetime.now(UTC).isoformat(),
    }
    out = Path(seal_path) if seal_path else default_seal_path(log_path)
    out.write_text(json.dumps({**body, "hmac": _seal_mac(key, body)}, indent=2), encoding="utf-8")
    return out


def verify_seal(log_path: str | Path, key: bytes, seal_path: str | Path | None = None) -> tuple[bool, str]:
    ok, message = AuditChainLogger.verify_chain_detail(log_path)
    if not ok:
        return False, message
    seal_file = Path(seal_path) if seal_path else default_seal_path(log_path)
    if not seal_file.exists():
        return False, "seal file does not exist"
    try:
        seal = json.loads(seal_file.read_text(encoding="utf-8"))
        mac = seal.pop("hmac")
        entries = int(seal["entries"])
        head = seal["head_hash"]
    except (ValueError, KeyError, TypeError):
        return False, "seal file is malformed"
    if not hmac.compare_digest(mac, _seal_mac(key, seal)):
        return False, "seal HMAC mismatch (wrong key or seal altered)"
    lines = Path(log_path).read_bytes().rstrip(b"\n").split(b"\n")
    if len(lines) < entries:
        return False, f"log truncated: seal covers {entries} entries but log has {len(lines)}"
    if json.loads(lines[entries - 1].decode("utf-8"))["entry_hash"] != head:
        return False, "log history was rewritten: sealed head hash not found at sealed position"
    return True, f"seal valid: {entries} sealed entries, head {head}"
