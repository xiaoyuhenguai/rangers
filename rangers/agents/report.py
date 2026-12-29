from __future__ import annotations

from rangers.agents.base import Outcome, RunContext
from rangers.report import vuln_report


def run_report(ctx: RunContext) -> Outcome:
    md, js = vuln_report.generate(ctx.repo, ctx.ws, draft=True)
    return Outcome("blocked", "Draft generated; formal assessment completion requires final export gates", {
        "draft": True, "report_md": str(md.relative_to(ctx.ws)),
        "report_json": str(js.relative_to(ctx.ws)),
    })
