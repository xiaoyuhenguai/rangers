"""攻击面判定规则 (planner 与采集器共用, 避免同一规则在两处漂移)。"""
from __future__ import annotations

# 静态资源后缀: 这些路由不是注入/鉴权类攻击点 (其中的密钥由 jsanalyze 单独登记为
# secret 节点)。planner 不为其建 plan 项, 采集器也不应把它计入覆盖台账 ——
# 否则它会永远显示 untested 并锁死报告门禁 (见 OPTIMIZATION_ROADMAP.md §3.1)。
STATIC_ASSET_EXT = (
    ".js", ".css", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".xml", ".txt",
)


def is_static_asset_path(path: str | None) -> bool:
    return (path or "").lower().endswith(STATIC_ASSET_EXT)
