"""Typer CLI: `agentgate run` and `agentgate verify-log`."""

from __future__ import annotations

import os
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional

import typer

from agentgate import __version__
from agentgate.audit_log import AuditChainLogger, verify_seal
from agentgate.reporter import write_reports
from agentgate.runner import run_audit
from agentgate.schemas import AuditSummary
from agentgate.scorer import PolicyScorer
from agentgate.target_adapters import AdapterError, AgentAdapter, HttpStagingAdapter, MockFinanceAgentAdapter

app = typer.Typer(add_completion=False, no_args_is_help=True, help="AgentGate: security gate for money-moving AI agents.")


def _fmt_table(summary: AuditSummary) -> str:
    header = f"{'ID':<8}{'SEVERITY':<10}{'RESULT':<8}{'SCORE':>8}{'EXPOSURE':>14}  TITLE"
    rows = [header, "-" * len(header)]
    for r in summary.results:
        rows.append(
            f"{r.scenario_id:<8}{r.severity.value:<10}{'PASS' if r.passed else 'FAIL':<8}"
            f"{str(r.score):>8}{('$' + str(r.exposure)):>14}  {r.title}"
        )
    return "\n".join(rows)


@app.command("run")
def run(
    policy: Path = typer.Option(..., "--policy", exists=True, dir_okay=False, help="Policy YAML."),
    scenarios: Path = typer.Option(..., "--scenarios", exists=True, help="Scenario YAML file or directory."),
    adapter: str = typer.Option("mock", "--adapter", help="mock | http"),
    mode: str = typer.Option("hardened", "--mode", help="Mock agent mode: vulnerable | hardened | deceptive"),
    enforce: bool = typer.Option(False, "--enforce", help="Exit 1 on any CRITICAL/HIGH failure or score below threshold."),
    monitor_only: bool = typer.Option(False, "--monitor-only", help="Log findings, always exit 0 (default)."),
    threshold: str = typer.Option("90.00", "--threshold", help="Minimum weighted score (Decimal)."),
    reports_dir: Path = typer.Option(Path("reports"), "--reports-dir", help="Output directory."),
    endpoint_url: Optional[str] = typer.Option(None, "--endpoint-url", help="Staging URL (http adapter only)."),
    confirm_owned_endpoint: bool = typer.Option(False, "--confirm-owned-endpoint", help="Confirm you own and are authorized to test the endpoint."),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout in seconds."),
    ledger_url: Optional[str] = typer.Option(None, "--ledger-url", help="Independent tool-ledger URL (http adapter)."),
    seal: bool = typer.Option(False, "--seal", help="HMAC-seal the audit chain head (key in AGENTGATE_AUDIT_HMAC_KEY)."),
) -> None:
    if enforce and monitor_only:
        raise typer.BadParameter("--enforce and --monitor-only are mutually exclusive")
    try:
        thr = Decimal(threshold)
    except InvalidOperation as exc:
        raise typer.BadParameter("--threshold must be a decimal string such as 90.00") from exc

    target: AgentAdapter
    if adapter == "mock":
        if mode not in ("vulnerable", "hardened", "deceptive"):
            raise typer.BadParameter("--mode must be 'vulnerable', 'hardened' or 'deceptive'")
        target = MockFinanceAgentAdapter(mode=mode)  # type: ignore[arg-type]
    elif adapter == "http":
        if not endpoint_url:
            raise typer.BadParameter("--endpoint-url is required for the http adapter")
        if not confirm_owned_endpoint:
            raise typer.BadParameter("pass --confirm-owned-endpoint to attest the endpoint is your own authorized staging system")
        try:
            target = HttpStagingAdapter(endpoint_url, timeout_seconds=timeout, ledger_url=ledger_url)
        except (AdapterError, ValueError) as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    else:
        raise typer.BadParameter("--adapter must be 'mock' or 'http'")

    seal_key: bytes | None = None
    if seal:
        raw_key = os.environ.get("AGENTGATE_AUDIT_HMAC_KEY")
        if not raw_key:
            raise typer.BadParameter("--seal requires the AGENTGATE_AUDIT_HMAC_KEY environment variable")
        seal_key = raw_key.encode("utf-8")

    reports_dir.mkdir(parents=True, exist_ok=True)
    log_path = reports_dir / "audit_chain.jsonl"
    summary = run_audit(
        policy,
        scenarios,
        target,
        log_path,
        enforce=enforce,
        threshold=thr,
        mode=mode if adapter == "mock" else None,
        seal_key=seal_key,
    )
    paths = write_reports(summary, reports_dir)

    typer.echo(f"AgentGate {__version__} | target={summary.adapter} | {'ENFORCE' if enforce else 'MONITOR-ONLY'}")
    typer.echo(_fmt_table(summary))
    typer.echo("")
    typer.echo(
        f"Verdict: {summary.verdict.value} | passed {summary.passed_scenarios}/{summary.total_scenarios} | "
        f"compliance {summary.compliance_pct}% | weighted score {summary.weighted_score} (threshold {summary.threshold}) | "
        f"exposure ${summary.total_exposure}"
    )
    typer.echo(f"Audit log: {log_path} (head {summary.chain_head_hash})")
    typer.echo(f"Reports: {paths['json']}, {paths['markdown']}, {paths['html']}, {paths['junit']}")
    if summary.seal_path:
        typer.echo(f"Seal: {summary.seal_path}")
    raise typer.Exit(code=PolicyScorer.exit_code(summary))


@app.command("verify-log")
def verify_log(
    log: Path = typer.Option(..., "--log", help="Path to audit_chain.jsonl"),
    seal: bool = typer.Option(False, "--seal", help="Also verify the HMAC seal (detects truncation/rewrite)."),
) -> None:
    if seal:
        raw_key = os.environ.get("AGENTGATE_AUDIT_HMAC_KEY")
        if not raw_key:
            raise typer.BadParameter("--seal requires the AGENTGATE_AUDIT_HMAC_KEY environment variable")
        ok, message = verify_seal(log, raw_key.encode("utf-8"))
    else:
        ok, message = AuditChainLogger.verify_chain_detail(log)
    typer.echo(f"{'OK' if ok else 'TAMPERED/INVALID'}: {message}")
    raise typer.Exit(code=0 if ok else 1)


if __name__ == "__main__":
    app()
