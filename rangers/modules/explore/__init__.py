"""资产探测模块 (二期): 域名 → 子域名/存活/指纹/密钥/敏感路径 → 候选清单。"""
from rangers.modules.registry import ModuleSpec, register

register(ModuleSpec(
    name="explore",
    title="资产探测",
    description="根域名 → 被动子域名收集 + 只读 GET 探测 → 存活/指纹/密钥/敏感路径 → 候选清单",
    capabilities=("subdomain-collect", "liveness-probe", "fingerprint",
                  "secret-scan", "sensitive-path"),
    cli_group="explore",
    artifact_dir="explore/<域名>/",
    installed=True,
    entry="rangers.modules.explore.cli:app",
))
