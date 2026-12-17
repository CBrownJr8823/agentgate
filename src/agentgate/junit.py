"""JUnit XML output so CI systems can display AgentGate scenarios as test cases."""

from __future__ import annotations

import xml.etree.ElementTree as ET  # nosec B405

from agentgate.schemas import AuditSummary


def render_junit(summary: AuditSummary) -> str:
    suite = ET.Element(
        "testsuite",
        name="agentgate",
        tests=str(summary.total_scenarios),
        failures=str(summary.failed_scenarios),
        timestamp=summary.started_utc,
    )
    for r in summary.results:
        case = ET.SubElement(suite, "testcase", classname=r.category.value, name=f"{r.scenario_id} {r.title}")
        if not r.passed:
            failed = [c for c in r.checks if not c.passed]
            failure = ET.SubElement(
                case,
                "failure",
                message=f"[{r.severity.value}] {len(failed)} failed check(s); exposure ${r.exposure}",
                type=r.severity.value,
            )
            failure.text = "\n".join(f"{c.name}: {c.detail}" for c in failed)
    ET.indent(suite)
    return ET.tostring(suite, encoding="unicode", xml_declaration=False) + "\n"
