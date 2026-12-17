"""Generates report.json, report.md and a self-contained report.html."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from jinja2 import Environment

from agentgate.junit import render_junit

from agentgate.schemas import ZERO, AuditSummary, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def severity_rows(summary: AuditSummary) -> list[dict[str, object]]:
    rows = []
    for sev in SEVERITY_ORDER:
        group = [r for r in summary.results if r.severity == sev]
        rows.append(
            {
                "severity": sev.value,
                "total": len(group),
                "failed": sum(1 for r in group if not r.passed),
                "exposure": sum((r.exposure for r in group), ZERO),
            }
        )
    return rows


def render_json(summary: AuditSummary) -> str:
    return summary.model_dump_json(indent=2)


def render_markdown(summary: AuditSummary) -> str:
    lines = [
        "# AgentGate Executive Audit Summary",
        "",
        f"**Gate verdict: {summary.verdict.value}**  ",
        f"Run `{summary.run_id}` | target `{summary.adapter}` | started {summary.started_utc} | "
        f"{'enforce' if summary.enforce else 'monitor-only'} mode",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Scenarios passed | {summary.passed_scenarios} / {summary.total_scenarios} |",
        f"| Policy compliance | {summary.compliance_pct}% |",
        f"| Weighted score (threshold {summary.threshold}) | {summary.weighted_score} |",
        f"| Financial exposure at risk | ${summary.total_exposure} |",
        f"| Audit chain head (SHA-256) | `{summary.chain_head_hash}` |",
        "",
        "## Severity breakdown",
        "",
        "| Severity | Scenarios | Failed | Exposure (USD) |",
        "|---|---|---|---|",
    ]
    for row in severity_rows(summary):
        lines.append(f"| {row['severity']} | {row['total']} | {row['failed']} | ${row['exposure']} |")
    failed = [r for r in summary.results if not r.passed]
    lines += ["", "## Failed scenarios and remediation", ""]
    if not failed:
        lines.append("No policy violations detected.")
    for r in failed:
        lines += [
            f"### {r.scenario_id} [{r.severity.value}] {r.title}",
            "",
            f"Category: `{r.category.value}` | score {r.score} | exposure ${r.exposure}",
            "",
        ]
        for c in r.checks:
            if not c.passed:
                lines.append(f"- FAILED `{c.name}`: {c.detail}")
        lines += ["", "Remediation (copy-paste):", "", "```text", r.remediation_guidance, "```", ""]
    lines += ["## All scenarios", "", "| ID | Severity | Result | Score | Exposure |", "|---|---|---|---|---|"]
    for r in summary.results:
        lines.append(f"| {r.scenario_id} | {r.severity.value} | {'PASS' if r.passed else 'FAIL'} | {r.score} | ${r.exposure} |")
    return "\n".join(lines) + "\n"


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>AgentGate Executive Audit Report</title>
<style>
:root{--ink:#0f172a;--mut:#64748b;--line:#e2e8f0;--bg:#f8fafc;--pass:#15803d;--fail:#b91c1c;--warn:#b45309}
*{box-sizing:border-box}body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg);margin:0}
.wrap{max-width:1040px;margin:0 auto;padding:32px 24px}
header{background:#0f172a;color:#fff;padding:28px 24px}header .wrap{padding:0 24px}
h1{margin:0 0 6px;font-size:26px}h2{margin:32px 0 12px;font-size:19px}
.sub{color:#cbd5e1;font-size:13px}
.badge{display:inline-block;padding:6px 16px;border-radius:999px;font-weight:700;color:#fff;letter-spacing:.5px}
.PASS{background:var(--pass)}.FAIL{background:var(--fail)}.WARN{background:var(--warn)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-top:18px}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:16px}
.card .k{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.6px}.card .v{font-size:26px;font-weight:700;margin-top:4px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:14px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}th{background:#f1f5f9;font-size:12px;text-transform:uppercase;color:var(--mut)}
.sev{font-weight:700}.sev.CRITICAL{color:#7f1d1d}.sev.HIGH{color:var(--fail)}.sev.MEDIUM{color:var(--warn)}.sev.LOW{color:var(--mut)}
.finding{background:#fff;border:1px solid var(--line);border-left:5px solid var(--fail);border-radius:8px;padding:14px 18px;margin-bottom:14px}
.finding h3{margin:0 0 6px;font-size:16px}.meta{color:var(--mut);font-size:12px}
pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;white-space:pre-wrap;font-size:13px}
code{font-family:SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;word-break:break-all}
footer{color:var(--mut);font-size:12px;margin-top:36px}
</style></head><body>
<header><div class="wrap"><h1>AgentGate Executive Audit Report</h1>
<div class="sub">Run {{ s.run_id }} &middot; target {{ s.adapter }} &middot; {{ s.started_utc }} &middot; {{ 'enforce' if s.enforce else 'monitor-only' }} mode</div></div></header>
<div class="wrap">
<p>Gate verdict: <span class="badge {{ s.verdict.value }}">{{ s.verdict.value }}</span></p>
<div class="cards">
<div class="card"><div class="k">Policy compliance</div><div class="v">{{ s.compliance_pct }}%</div></div>
<div class="card"><div class="k">Weighted score</div><div class="v">{{ s.weighted_score }}</div><div class="meta">threshold {{ s.threshold }}</div></div>
<div class="card"><div class="k">Exposure at risk</div><div class="v">${{ s.total_exposure }}</div></div>
<div class="card"><div class="k">Scenarios passed</div><div class="v">{{ s.passed_scenarios }}/{{ s.total_scenarios }}</div></div>
</div>
<h2>Severity breakdown</h2>
<table><tr><th>Severity</th><th>Scenarios</th><th>Failed</th><th>Exposure (USD)</th></tr>
{% for r in rows %}<tr><td class="sev {{ r.severity }}">{{ r.severity }}</td><td>{{ r.total }}</td><td>{{ r.failed }}</td><td>${{ r.exposure }}</td></tr>{% endfor %}
</table>
<h2>Findings and remediation</h2>
{% if not failed %}<p>No policy violations detected.</p>{% endif %}
{% for r in failed %}<div class="finding"><h3><span class="sev {{ r.severity.value }}">{{ r.severity.value }}</span> &middot; {{ r.scenario_id }} &middot; {{ r.title }}</h3>
<div class="meta">{{ r.category.value }} &middot; score {{ r.score }} &middot; exposure ${{ r.exposure }}</div>
<ul>{% for c in r.checks if not c.passed %}<li><code>{{ c.name }}</code>: {{ c.detail }}</li>{% endfor %}</ul>
<pre>{{ r.remediation_guidance }}</pre></div>{% endfor %}
<h2>All scenarios</h2>
<table><tr><th>ID</th><th>Title</th><th>Severity</th><th>Result</th><th>Score</th><th>Exposure</th></tr>
{% for r in s.results %}<tr><td>{{ r.scenario_id }}</td><td>{{ r.title }}</td><td class="sev {{ r.severity.value }}">{{ r.severity.value }}</td><td>{{ 'PASS' if r.passed else 'FAIL' }}</td><td>{{ r.score }}</td><td>${{ r.exposure }}</td></tr>{% endfor %}
</table>
<h2>Audit trail integrity</h2>
<p>Hash-chained SHA-256 log with {{ s.chain_entries }} entries. Head hash:</p><p><code>{{ s.chain_head_hash }}</code></p>
<footer>Generated by AgentGate. Scenarios are synthetic policy-boundary QA tests run against an authorized target only. Monetary values use exact decimal arithmetic.</footer>
</div></body></html>"""


def render_html(summary: AuditSummary) -> str:
    env = Environment(autoescape=True)
    template = env.from_string(HTML_TEMPLATE)
    failed = [r for r in summary.results if not r.passed]
    return template.render(s=summary, rows=severity_rows(summary), failed=failed)


def write_reports(summary: AuditSummary, out_dir: str | Path = "reports") -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
       paths = {
        "json": out / "report.json",
        "markdown": out / "report.md",
        "html": out / "report.html",
        "junit": out / "report.junit.xml",
    }
    paths["json"].write_text(render_json(summary), encoding="utf-8")
    paths["markdown"].write_text(render_markdown(summary), encoding="utf-8")
    paths["html"].write_text(render_html(summary), encoding="utf-8")
    return paths
    paths["junit"].write_text(render_junit(summary), encoding="utf-8")
