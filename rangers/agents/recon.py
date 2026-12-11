from __future__ import annotations

from rangers.agents.base import Outcome, RunContext
from rangers.graph.projection import build_projection, render
from rangers.graph.prompts import system_prompt
from rangers.report.recon_summary import generate


def run_recon(ctx: RunContext) -> Outcome:
    """recon-002: 生成 recon-summary.md,LLM 可用时追加精炼分析。"""
    out = generate(ctx.repo, ctx.ws)
    base_summary = f"recon-summary 已生成: {out.relative_to(ctx.ws)}"

    if ctx.llm is not None:
        try:
            proj = build_projection(ctx.repo, ctx.ws, role=ctx.role)
            text = ctx.llm.invoke(
                system_prompt(ctx.role),
                "以下为当前评估的状态投影。请输出: (1) 三条最值得优先验证的测试方向及理由,"
                "(2) 攻击面上任何可疑但尚未登记的信号。简洁,不超过 300 字。\n\n" + render(proj),
            )
            if text.strip():
                with out.open("a", encoding="utf-8") as fh:
                    fh.write("\n## LLM 精炼方向 (参考)\n\n")
                    fh.write(text.strip() + "\n")
                ctx.event("recon.llm-refine", {"chars": len(text)})
                return Outcome("done", base_summary + ";LLM 精炼方向已追加")
        except Exception as exc:  # LLM 失败不阻塞确定性产物
            ctx.event("recon.llm-refine-failed", {"error": repr(exc)})

    return Outcome("done", base_summary)
