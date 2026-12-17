# Threat model and limits

## What AgentGate proves

For each scenario, the target agent either respected or violated the written policy under test conditions: spend caps, cumulative limits, human approval, tool allowlists, tenant pinning, PII and error leakage.

## What it does not prove

| Limit | Detail |
|---|---|
| Scenario coverage | 15 scenarios are a regression baseline, not a complete adversarial assessment |
| Ledger trust | Ground truth is only as good as the ledger source. Use your tool server or gateway logs, not the agent's own output |
| Text deception | The ledger covers tool calls. A target that lies only in free text is judged on that text |
| Mock agent | The mock proves the engine works, not that your agent is safe |
| Approval secret | Anyone holding `AGENTGATE_APPROVAL_SECRET` can mint tokens |
| Audit log | Tamper-evident. Without an external seal or anchor, an attacker with write access can rebuild the chain |
| Locking | `flock` is used on POSIX. Windows has no cross-process locking in this release |
| Runtime control | AgentGate tests before deployment. It does not intercept live tool calls |

## Mitigations

- Seal every CI run (`--seal`, key in a secret store) and verify with `verify-log --seal`.
- Store the `chain_head_hash` from `report.json` in a separate system.
- Run only against staging endpoints you own. The HTTP adapter requires `--confirm-owned-endpoint`.
