"""sweep 联动模块 (二期): explore candidates → 批量 workspace → 并行评估 → 汇总。"""
from rangers.modules.registry import ModuleSpec, register

register(ModuleSpec(
    name="sweep",
    title="全量联动",
    description="candidates/域名 → 优先级过滤 → 批量 workspace 初始化 → 可选并行评估 → 汇总",
    capabilities=("candidates-load", "workspace-batch-init", "parallel-execute",
                  "aggregate-report"),
    cli_group="sweep",
    artifact_dir="sweep/<名>/",
    installed=True,
    entry="rangers.modules.sweep.cli:app",
))
