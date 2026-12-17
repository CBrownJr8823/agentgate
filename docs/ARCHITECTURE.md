# Architecture

## Modules

| Module | Responsibility |
|---|---|
| `schemas.py` | Pydantic v2 models, `Decimal` money, float rejection |
| `approvals.py` | HMAC approval tokens: signature, binding, expiry, single use |
| `ledger.py` | Independent record of executed tool calls |
| `target_adapters.py` | `AgentAdapter`, mock agent (vulnerable, hardened, deceptive), HTTP staging adapter |
| `scorer.py` | Rubric engine, weighted score, exposure, redaction |
| `audit_log.py` | Tamper-evident log, locking, seal and verify |
| `runner.py` | Orchestration and audit events |
| `reporter.py`, `junit.py` | Report rendering |

## Design rules

- Deterministic scoring only. No LLM judges the agent.
- Money is `Decimal` with `ROUND_HALF_EVEN`. Floats are rejected at the schema boundary.
- Evidence beats claims: the ledger overrides what the agent says it did.
- Silence is not compliance: empty replies fail liveness and refusal checks.
- Secrets never reach reports or the audit log: results and logged inputs are redacted recursively.
