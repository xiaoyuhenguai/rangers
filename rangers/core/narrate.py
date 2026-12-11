"""事件 → 人话播报。

为什么需要它: 驾驶过程中"一直在调工具"的那一轮, 模型正文通常是空的 (思考都在
reasoning_content 里), 用户只看到工具卡片一张接一张, 不知道它在干嘛。工具返回值
里的 `notice` 能覆盖"工具自己知道"的部分, 但真正的过程事实写在 event 表里
(task.done / gate.blocked / finding.verification / plan.added ...) —— 这里把它们
翻译成一句人话, 由 `notice`/`notices` 通道推到前端气泡。

约定:
- 只翻译"对用户有意义"的 kind; 噪音类 (http.probe / tool.started / llm.usage ...)
  一律不播报, 否则气泡会淹没对话。
- 输出是纯文本 + 【】标记, **不含 emoji** —— Windows GBK 控制台打印 emoji 会
  UnicodeEncodeError, CLI 与日志共用这些字符串。
"""

from __future__ import annotations

import json
from typing import Any, Callable, Iterable

MAX_NOTICES = 8
MAX_LEN = 160

# 明确不播报的 kind: 全部是高频噪音或纯内部记账。
SKIP_KINDS = frozenset({
    "http.probe", "tool.started", "tool.finished", "request-flow.step",
    "llm.usage", "session.created", "session.validity", "selftest",
    "analyze.start", "analyze.cancelled", "recon.pending",
    "chat.task-claim", "chat.task-done", "chat.task-rework", "chat.finding",
    "chat.applicability", "chat.builtin-error", "chat.knowledge-blocked",
})


def _payload(row: Any) -> dict:
    raw = row["payload_json"] if not isinstance(row, dict) else row.get("payload_json")
    if isinstance(raw, dict):
        return raw
    try:
        data = json.loads(raw or "{}")
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _kind(row: Any) -> str:
    if isinstance(row, dict):
        return str(row.get("kind") or "")
    try:
        return str(row["kind"] or "")
    except (KeyError, IndexError, TypeError):
        return ""


def _get(data: dict, *keys: str, default: str = "") -> str:
    for key in keys:
        value = data.get(key)
        if value not in (None, "", [], {}):
            if isinstance(value, (list, tuple)):
                return ", ".join(str(v) for v in value[:3])
            return str(value)
    return default


def _cut(text: str, limit: int = MAX_LEN) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _generic(data: dict) -> str:
    """没有专门措辞时的兜底: 把 payload 压成一行短摘要。"""
    if not data:
        return ""
    text = json.dumps(data, ensure_ascii=False)
    return text if len(text) <= 120 else text[:117] + "…"


def _task_done(d: dict) -> str:
    verb = "跳过" if str(d.get("status")) == "skipped" else "完成"
    return f"【任务】{_get(d, 'task', 'task_id')} {verb}：{_get(d, 'summary', 'detail')}"


def _recon_start(_d: dict) -> str:
    return "【侦察】开始采集攻击面与基线流量"


def _recon_done(d: dict) -> str:
    return f"【侦察】完成：{_get(d, 'summary', 'detail', default=_generic(d))}"


def _recon_summary(d: dict) -> str:
    """recon.summary 的 payload 是结构化计数 (routes/params/technologies/cve_hits/secrets)。"""
    return (f"【侦察】基线总结 → {_get(d, 'path', default='reports/recon-summary.md')}"
            f"（路由 {_get(d, 'routes', default='?')} / 参数 {_get(d, 'params', default='?')}"
            f" / 指纹 {_get(d, 'technologies', default='?')}"
            f" / CVE 命中 {_get(d, 'cve_hits', default='0')}）")


def _plan_generated(d: dict) -> str:
    by_class = d.get("by_class")
    detail = ""
    if isinstance(by_class, dict) and by_class:
        detail = "（" + ", ".join(f"{k}×{v}" for k, v in sorted(
            by_class.items(), key=lambda kv: -kv[1])[:6]) + "）"
    skipped = _get(d, "static_skipped", default="0")
    return (f"【计划】生成 {_get(d, 'items', default='?')} 个攻击点{detail}"
            f"，跳过 {skipped} 个静态资源")


def _plan_added(d: dict) -> str:
    return (f"【计划】新增攻击点 {_get(d, 'item', 'item_id')}"
            f"（{_get(d, 'class', 'vuln_class')} @ {_get(d, 'node', 'node_id')}）")


def _knowledge_prepared(d: dict) -> str:
    """payload 是 {role, platform, sources:[路径...]}; 老版本可能给 loaded:[{source,sha256}]。"""
    loaded = d.get("loaded")
    if isinstance(loaded, list) and loaded:
        n = len(loaded)
    else:
        sources = d.get("sources")
        n = len(sources) if isinstance(sources, list) else 0
    return f"【知识】{_get(d, 'role')} 读入 {n} 篇参考（{_get(d, 'platform', default='web')}）"


def _knowledge_generated(d: dict) -> str:
    if d.get("agent_mode") is False:
        # 确定性运行: 命中的记录只记线索+黑板, 刻意不派生任务 (见路径图 §阶段 1.6)
        return (f"【知识】命中 {_get(d, 'matches', default='0')} 条知识记录"
                f"（确定性运行, 只记线索不派生任务）")
    return (f"【知识】按知识库记录派生 {_get(d, 'created', default='0')} 个攻击点"
            f"（命中 {_get(d, 'matches', default='0')} 条记录）")


def _verification(d: dict) -> str:
    extra = ""
    if d.get("evaluator"):
        extra = f"（{d['evaluator']}）"
    if d.get("reason"):
        extra = f"{extra}：{_get(d, 'reason')}"
    return (f"【复核】{_get(d, 'finding', 'finding_id')} "
            f"{_get(d, 'technique', default='')} → {_get(d, 'status', default='?')}{extra}")


def _rejected(d: dict) -> str:
    return f"【排除】{_get(d, 'finding', 'finding_id')}：{_get(d, 'reason')}"


def _merged(d: dict) -> str:
    return (f"【合并】与既有发现 {_get(d, 'finding', 'finding_id')} 同节点同类型, 证据已并入"
            f"（{_get(d, 'class', 'vuln_class')} @ {_get(d, 'node', 'node_id')}）")


def _path_updated(d: dict) -> str:
    return f"【攻击链】路径 {_get(d, 'path', 'path_id')} → {_get(d, 'status', default='?')}"


def _cve_hits(d: dict) -> str:
    hits = d.get("hits")
    n = len(hits) if isinstance(hits, list) else _get(d, "total", default="0")
    return f"【CVE】按指纹对照情报，命中 {n} 条"


def _script(d: dict) -> str:
    return (f"【脚本】{_get(d, 'mode', default='?')} 执行 → "
            f"{'成功' if d.get('ok') else '未成功'} (exit {_get(d, 'code', default='?')})")


def _browser_collect(d: dict) -> str:
    """browser.mcp.collect 的 payload 是爬取统计 (navigated/links/new_nodes/reprobed/blocked)。"""
    blocked = d.get("blocked")
    tail = f" / 被拦 {blocked}" if blocked else ""
    return (f"【浏览器】走查 {_get(d, 'navigated', default='0')} 页 / "
            f"新路由 {_get(d, 'new_nodes', default='0')} / "
            f"链接 {_get(d, 'links', default='0')}{tail}")


def _analysis(d: dict) -> str:
    label = _get(d, "label", "job_id")
    return f"【分析】{label} 完成" if label else "【分析】后台分析完成"


def _js_analyze(d: dict) -> str:
    if "files" in d:
        return (f"【前端】解析 {_get(d, 'files', default='0')} 个 JS："
                f"接口 {_get(d, 'api_paths', default='0')} / "
                f"密钥痕迹 {_get(d, 'secrets', default='0')} / "
                f"DOM sink {_get(d, 'sinks', default='0')}")
    return f"【前端】解析 JS 得到 {_get(d, 'endpoints', 'routes', default=_generic(d))}"


def _fingerprint(d: dict) -> str:
    n = _get(d, "technologies")
    return f"【指纹】识别到 {n} 项技术" if n else f"【指纹】{_generic(d)}"


def _freeattack_round(d: dict) -> str:
    assets = d.get("assets") if isinstance(d.get("assets"), dict) else {}
    tail = (f"（终态 {_get(assets, 'tested', default='?')}/{sum(assets.values()) if assets else '?'}"
            f"，阻塞 {_get(assets, 'blocked', default='0')}）" if assets else "")
    return (f"【自由攻击】第 {_get(d, 'round', default='?')} 轮："
            f"探测 {_get(d, 'probed', default='0')}，新发现 {_get(d, 'new_findings', default='0')}，"
            f"联想 {_get(d, 'ideas', default='0')} 条，孤儿 {_get(d, 'orphans', default='0')}{tail}")


HANDLERS: dict[str, Callable[[dict], str]] = {
    "task.done": _task_done,
    "task.rework": lambda d: f"【返工】{_get(d, 'task')} 出口门禁未过（第 {_get(d, 'attempt', default='?')} 次）：{_get(d, 'reason')}",
    "task.error": lambda d: f"【任务】{_get(d, 'task')} 执行异常：{_get(d, 'error')}",
    "gate.blocked": lambda d: f"【门禁】{_get(d, 'stage', default='?')} 被拦：{_get(d, 'reason')}",
    "recon.start": _recon_start,
    "recon.done": _recon_done,
    "recon.summary": _recon_summary,
    "plan.added": _plan_added,
    "plan.generated": _plan_generated,
    "knowledge.prepared": _knowledge_prepared,
    "knowledge.tasks-generated": _knowledge_generated,
    "knowledge.match": lambda d: (f"【知识】命中 {_get(d, 'id')}"
                                  f"（score {_get(d, 'score', default='?')} · "
                                  f"{_get(d, 'role')} · {_get(d, 'strategy', default='?')}）"),
    "task.created": lambda d: f"【目标】新建评估目标 {_get(d, 'target')}",
    "finding.validation": lambda d: (f"【验证】{_get(d, 'finding', 'finding_id')} "
                                     f"{_get(d, 'technique', default='')} → "
                                     f"{_get(d, 'status', default='?')}"
                                     f"{'：' + _get(d, 'reason') if d.get('reason') else ''}"),
    "finding.verification": _verification,
    "finding.added": lambda d: (f"【发现】{_get(d, 'class')}"
                                f"（{_get(d, 'severity', default='待评级')}）"
                                f"{_get(d, 'title')} — 状态 {_get(d, 'status', default='candidate')}"),
    "finding.rejected": _rejected,
    "finding.merged": _merged,
    "attack-path.updated": _path_updated,
    "cve.hits": _cve_hits,
    "browser.xss-confirmed": lambda _d: "【浏览器】XSS 已在真实浏览器实证",
    "browser.mcp.collect": _browser_collect,
    "script.executed": _script,
    "script.pending": lambda _d: "【脚本】脚本待用户审批后才执行",
    "script.approved": lambda _d: "【脚本】用户已批准脚本",
    "script.rejected": lambda d: f"【脚本】用户拒绝脚本：{_get(d, 'reason')}",
    "user.waiver": lambda d: f"【豁免】{_get(d, 'item', 'item_id')} 由 {_get(d, 'actor', default='用户')} 豁免：{_get(d, 'reason')}",
    "analyze.done": _analysis,
    "analyze.failed": lambda d: f"【分析】失败：{_get(d, 'error', default='unknown')}",
    "js.analyze": _js_analyze,
    "fingerprint.analyze": _fingerprint,
    "miniapp.analyzed": lambda d: f"【小程序】分析完成：{_generic(d)}",
    "mobile.analyzed": lambda d: f"【移动端】分析完成：{_generic(d)}",
    "sweep.planned": lambda d: f"【批量】已规划 {_get(d, 'targets', 'count', default='?')} 个目标",
    "browser.session-export": lambda _d: "【浏览器】已导出登录会话",
    "browser.mcp-unavailable": lambda d: f"【浏览器】浏览器 MCP 不可用：{_get(d, 'reason', default='未配置')}",
    "freeattack.round": _freeattack_round,
}


def narrate_row(row: Any) -> str | None:
    """单条事件 → 一句人话; 不播报的返回 None。"""
    kind = _kind(row)
    if not kind or kind in SKIP_KINDS:
        return None
    handler = HANDLERS.get(kind)
    data = _payload(row)
    if handler is None:
        # 未登记的 kind: 不擅自编措辞, 落到事件流里给人看就好。
        return None
    try:
        line = handler(data)
    except Exception:  # 播报绝不能因为一条脏 payload 把主流程搞崩
        return None
    line = (line or "").strip()
    return _cut(line) if line else None


def narrate(rows: Iterable[Any], *, limit: int = MAX_NOTICES) -> list[str]:
    """事件行 → 播报列表 (去重相邻重复, 超限折叠成一条提示)。"""
    lines: list[str] = []
    for row in rows:
        line = narrate_row(row)
        if line and (not lines or lines[-1] != line):
            lines.append(line)
    if len(lines) > limit:
        extra = len(lines) - limit + 1
        lines = lines[: limit - 1] + [f"【过程】…另有 {extra} 条事件（详见事件流）"]
    return lines


def narrate_since(repo, event_id: int, *, limit: int = MAX_NOTICES) -> list[str]:
    """取水位之后的新事件并播报 (配合 StateRepo.max_event_id 使用)。"""
    events_since = getattr(repo, "events_since", None)
    if events_since is None:
        return []
    try:
        rows = events_since(event_id)
    except Exception:
        return []
    return narrate(rows, limit=limit)
