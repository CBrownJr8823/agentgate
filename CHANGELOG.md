# Changelog

All notable changes to AgentGate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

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
