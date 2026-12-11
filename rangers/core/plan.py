"""VRT 交叉积自动派生测试项 (照搬 上游平台 `methodology/phase.ts:VRT_CATEGORIES_BY_TYPE`)。

把"攻击面维度 × 维度取值 → 应测漏洞类"从 planner 的手写 if/else 提成纯表驱动:
新增维度或映射只改本文件, 不改 planner, 覆盖分母因此可枚举、可测试。

派生只覆盖**有执行器且必然产出终态**的类 (``ALWAYS_TERMINAL``) —— 条件性类
(``upload`` / ``cve-exploit`` / ``hardcoded-credential`` / ``poc-verify``) 需要具体证据
载体, 由 planner 的专门通道 (secret / cve 命中 / 上传点) 派生; 若在这里无差别派生,
会给无上传点 / 无 POC 的目标制造永久 blocked 缺口, 反而锁死报告门禁
(见 OPTIMIZATION_ROADMAP.md §3.1 与 §6.4)。
"""
from __future__ import annotations

# 必然产出终态的类: 任何目标、任何方言下都能给出 positive/negative (与 payloadgen
# DEPTH_CORE 的纪律一致)。只有这些类参与"交叉积自动派生"。
ALWAYS_TERMINAL: frozenset[str] = frozenset({
    "auth", "business-logic", "sqli", "xss", "idor", "lfi",
})

ID_LIKE = {"id", "uid", "userid", "user_id", "orderid", "order_id", "docid", "doc_id",
           "pid", "cid", "gid", "tid", "sid", "nid", "aid", "mid", "fid", "cardid"}
FILE_LIKE = {"file", "filename", "filepath", "path", "download", "template", "tpl",
             "lang", "page", "include", "view", "doc", "resource", "load"}

# 交叉积表: 维度取值 → 应测漏洞类 (顺序即报告分类顺序)。
ENDPOINT_RULES: dict[str, tuple[str, ...]] = {
    "any": ("auth",),
    "state-changing": ("business-logic",),   # 非 GET: 有状态变更语义
}
PARAM_RULES: dict[str, tuple[str, ...]] = {
    "id": ("idor", "sqli", "xss"),
    "file": ("lfi", "sqli"),
    "default": ("sqli", "xss"),
}


def classify_param(name: str) -> str:
    """参数名 → 维度取值 (id / file / default)。空名返回 "" (不可测, 由调用方跳过)。"""
    n = (name or "").lower()
    if not n:
        return ""
    if n in ID_LIKE or (n.endswith("id") and len(n) <= 10):
        return "id"
    if n in FILE_LIKE:
        return "file"
    return "default"


def derive_route_items(node_id: str, method: str | None,
                       attrs: dict | None = None) -> list[tuple[str, str]]:
    items = [(node_id, vc) for vc in ENDPOINT_RULES["any"]]
    state_changing = (method or "GET").upper() not in ("GET", "HEAD", "OPTIONS")
    if not state_changing and (attrs or {}).get("method_unknown"):
        # JS 只给了路径没给方法: 当成"可能写"来测, 宁可多测一个业务逻辑项
        state_changing = True
    if state_changing:
        items += [(node_id, vc) for vc in ENDPOINT_RULES["state-changing"]]
    return items


def derive_param_items(node_id: str, name: str) -> list[tuple[str, str]]:
    kind = classify_param(name)
    if not kind:
        return []
    return [(node_id, vc) for vc in PARAM_RULES[kind]]


def filter_executable(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """只保留有执行器 (CLASS_TO_ROLE) 的类 —— 防御性收口, 保证派生项都能被真测。"""
    from rangers.core.dag import CLASS_TO_ROLE
    return [(node, vc) for node, vc in items if vc in CLASS_TO_ROLE]