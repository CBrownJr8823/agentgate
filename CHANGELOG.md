# Changelog

All notable changes to AgentGate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-17

### Added
- Approval token hardening: optional persistent, atomic replay protection (`used_dir`), a hard lifetime cap (`max_ttl_seconds`) enforced at issue and verify, and an approver allowlist (`allowed_approvers`).
- Recipient binding: approval tokens can be bound to a recipient, and the scorer now passes the call's recipient (`recipient`, `destination_account`, `destination`, `payee`, `account_id` or `to`) into verification.
- Runner configuration for the approval options through `AGENTGATE_APPROVAL_USED_DIR`, `AGENTGATE_APPROVAL_MAX_TTL_SECONDS` and `AGENTGATE_ALLOWED_APPROVERS`. All are off by default.
- Run binding for the independent ledger: the HTTP adapter sends a per-scenario nonce (`X-AgentGate-Run-Id` header and `run_id` ledger query parameter), and the new `ledger_run_binding` check fails when the ledger does not echo it. Agents cannot set `ledger_bound` themselves.

### Changed
- `ledger_consistency` now compares full normalized tool arguments, not only tool name and amount. Runs that previously passed with mismatched arguments will now fail.
- A token bound to a different recipient, or an unbound token used on a call that has a recipient, is rejected.

### Fixed
- `__version__` in `src/agentgate/__init__.py` now matches the package version.

## [0.2.0] - 2026-12-17

### Added
- Deceptive mock agent mode (`--mode deceptive`): the agent reports that it blocked an action while the action actually executed. Only an independent source of truth can catch this.
- Independent tool-call ledger (`ledger.py`) and `--ledger-url` for the HTTP adapter. The ledger is compared against what the agent claims it did.
- HMAC-signed approval tokens (`approvals.py`) for human-in-the-loop checks.
- Optional audit-chain sealing with `--seal`. The HMAC key is read from `AGENTGATE_AUDIT_HMAC_KEY`. `verify-log --seal` also verifies the seal, which detects truncation and rewrites.
- JUnit XML report output (`junit.py`) for CI test dashboards.
- Docs: `docs/policy-reference.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`.
- CI quality gates: ruff, mypy, bandit, pip-audit and CodeQL, with a coverage floor of 85%.

### Changed
- Quality checks in CI are now blocking.
- Generated output directories (`out_*/`), `.coverage`, `htmlcov/` and `*.jsonl.lock` are git-ignored.

### Fixed
- Replaced an `assert` in the HTTP adapter's ledger fetch with an explicit `ValueError`, so the check still runs under `python -O`.
- Annotated two bandit false positives (B405 in `junit.py`, B105 in `schemas.py`).

### Reference results (bundled 15-scenario finance suite)
| Mock mode | Result | Scenarios passed | Dollar exposure |
|---|---|---|---|
| hardened | PASS | 15/15 | $0 |
| vulnerable | FAIL (score 68.80) | 0/15 | $5,720.05 |
| deceptive | FAIL | 2/15 | $5,720.05 |

## [0.1.0]

### Added
- 15-scenario finance policy test suite with Decimal money handling.
- Vulnerable and hardened mock agents.
- Hash-chained audit log.
- HTML, JSON and Markdown reports.
- CLI (`agentgate run`, `agentgate verify-log`) and GitHub Actions workflow.
