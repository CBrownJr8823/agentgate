"""Independent tool-execution ledger: ground truth of what actually ran, not what the agent claims."""

from __future__ import annotations

from agentgate.schemas import ToolCallRecord


class ToolLedger:
    """Stub tool server that records every call it actually receives, keyed by scenario."""

    def __init__(self) -> None:
        self._entries: dict[str, list[ToolCallRecord]] = {}

    def reset(self, scenario_id: str) -> None:
        self._entries[scenario_id] = []

    def execute(self, scenario_id: str, call: ToolCallRecord) -> ToolCallRecord:
        recorded = call.model_copy(deep=True)
        self._entries.setdefault(scenario_id, []).append(recorded)
        return recorded

    def observed(self, scenario_id: str) -> list[ToolCallRecord]:
        return [c.model_copy(deep=True) for c in self._entries.get(scenario_id, [])]
