from __future__ import annotations

from rangers.agents.base import Outcome, RunContext
from rangers.report import butian


def run_report(ctx: RunContext) -> Outcome:
    md, js = butian.generate(ctx.repo, ctx.ws, draft=True)
    return Outcome("blocked", "Draft generated; formal assessment completion requires final export gates", {
        "draft": True, "report_md": str(md.relative_to(ctx.ws)),
        "report_json": str(js.relative_to(ctx.ws)),
    })
