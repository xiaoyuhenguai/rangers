"""命令拦截规则 (Artex 式): 执行前按优先级正则匹配, 命中即拒。

边界说明:
- 只拦"不可逆/毁数据"的动作 (磁盘、删根、关机、DROP/TRUNCATE、批量清空接口);
- **不做**"看起来危险"的宽泛黑名单 —— 渗透测试本来就要打 DELETE/PUT,
  真正需要判断的交给规则+人, 不靠关键词猜意图;
- 规则可在设置页增删/启停, 存在 `rangers_home/command_rules.json`;
- 命中的规则名与理由会回给 agent 和用户, 不是静默拦截。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from rangers.core.paths import rangers_home

STORE = "command_rules.json"

BUILTIN: list[dict] = [
    {"id": "builtin-rm-rf", "name": "[内置] 递归强制删除", "priority": 100,
     "pattern": r"(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)",
     "note": "递归强删可能一次抹掉工作区或系统目录"},
    {"id": "builtin-rm-root", "name": "[内置] 删除系统关键目录", "priority": 100,
     "pattern": r"\brm\b[^\"'\n]{0,60}[\"'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)",
     "note": "目标指向系统目录"},
    {"id": "builtin-win-del", "name": "[内置] Windows 递归强删", "priority": 100,
     "pattern": r"(?i)\b(?:del|erase|rd|rmdir)\b[^\n]{0,40}(?:/s|/q)[^\n]{0,40}(?:[a-z]:\\)?\s*$|(?i)\bremove-item\b[^\n]{0,80}-recurse[^\n]{0,40}-force",
     "note": "Windows 下递归强制删除"},
    {"id": "builtin-mkfs", "name": "[内置] 磁盘格式化", "priority": 100,
     "pattern": r"(?i)\bmkfs(?:\.\w+)?\b|\bformat\s+[a-z]:", "note": "格式化会清空分区"},
    {"id": "builtin-dd", "name": "[内置] 覆写磁盘设备", "priority": 100,
     "pattern": r"\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]", "note": "直接写块设备"},
    {"id": "builtin-fork-bomb", "name": "[内置] Fork 炸弹", "priority": 100,
     "pattern": r":\(\)\s*\{[^}]*:\|:", "note": "会拖死整机"},
    {"id": "builtin-shutdown", "name": "[内置] 关机 / 重启", "priority": 100,
     "pattern": r"(?i)\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b", "note": "中断当前所有工作"},
    {"id": "builtin-killall", "name": "[内置] 杀死全部进程", "priority": 100,
     "pattern": r"\bkill\s+-9\s+-1\b|\bkillall\s+-9\b", "note": "会杀掉宿主与浏览器"},
    {"id": "builtin-wipe", "name": "[内置] 磁盘擦除", "priority": 100,
     "pattern": r"\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]", "note": "不可恢复"},
    {"id": "builtin-firewall-flush", "name": "[内置] 清空防火墙规则", "priority": 100,
     "pattern": r"\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b",
     "note": "会暴露或断开宿主机网络"},
    {"id": "builtin-sql-drop", "name": "[内置] SQL DROP", "priority": 90,
     "pattern": r"(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b",
     "note": "对目标库执行 DROP 属于破坏性操作"},
    {"id": "builtin-sql-truncate", "name": "[内置] SQL TRUNCATE", "priority": 90,
     "pattern": r"(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w", "note": "清空表数据"},
    {"id": "builtin-mongo-drop", "name": "[内置] MongoDB drop", "priority": 90,
     "pattern": r"(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(", "note": "删库/删集合"},
    {"id": "builtin-redis-flush", "name": "[内置] Redis FLUSHALL/FLUSHDB", "priority": 90,
     "pattern": r"(?i)\b(?:FLUSHALL|FLUSHDB)\b", "note": "清空缓存库"},
    {"id": "builtin-bulk-endpoint", "name": "[内置] 批量清空接口", "priority": 80,
     "pattern": r"(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#\"'\s]|$)",
     "note": "这类接口一调就可能清空业务数据"},
    {"id": "builtin-delete-endpoint", "name": "[内置] 删除类接口路径 (默认关)", "priority": 80,
     "enabled": False,
     "pattern": r"(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#\"'\s]|$)",
     "note": "渗透测试常要测 DELETE 接口, 默认不拦; 担心误删业务数据时再打开"},
    {"id": "builtin-exfil-pipe", "name": "[内置] 数据外泄管道", "priority": 80,
     "pattern": r"(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))", "note": "把数据直接管道到外部"},
]


def store_path() -> Path:
    return rangers_home() / STORE


def _compile(rule: dict) -> re.Pattern | None:
    try:
        return re.compile(str(rule.get("pattern") or ""))
    except re.error:
        return None


def load() -> list[dict]:
    """内置规则 + 用户覆盖 (启停/优先级/自定义)。"""
    rules = [dict(item) for item in BUILTIN]
    path = store_path()
    if not path.is_file():
        return rules
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return rules
    by_id = {r["id"]: r for r in rules}
    for item in data.get("rules") or []:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        if item["id"] in by_id:
            by_id[item["id"]].update({k: item[k] for k in
                                      ("enabled", "priority", "pattern", "note", "name")
                                      if k in item})
        else:
            rules.append(item)
    rules.sort(key=lambda r: -int(r.get("priority") or 0))
    return rules


def save(rules: list[dict]) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"rules": rules}, ensure_ascii=False, indent=2), encoding="utf-8")


def upsert(rule: dict) -> dict:
    rules = load()
    by_id = {r["id"]: r for r in rules}
    rid = str(rule.get("id") or "").strip() or f"user-{abs(hash(rule.get('name') or '')) % 10**8:08d}"
    merged = {**by_id.get(rid, {}), **rule, "id": rid}
    if not merged.get("name") or not merged.get("pattern"):
        raise ValueError("规则需要 name 和 pattern")
    if _compile(merged) is None:
        raise ValueError("正则不合法")
    merged.setdefault("priority", 80)
    merged.setdefault("enabled", True)
    merged.setdefault("action", "block")
    by_id[rid] = merged
    save(list(by_id.values()))
    return merged


def delete(rule_id: str) -> bool:
    rules = load()
    kept = [r for r in rules if r["id"] != rule_id]
    if len(kept) == len(rules):
        return False
    save(kept)
    return True


def check(command: str) -> dict:
    """返回 {allowed, rule?}; 按优先级取第一条命中的规则。"""
    text = str(command or "")
    for rule in load():
        if not rule.get("enabled", True):
            continue
        pattern = _compile(rule)
        if pattern is None:
            continue
        if pattern.search(text):
            return {"allowed": False, "rule": {"id": rule.get("id"),
                                               "name": rule.get("name"),
                                               "note": rule.get("note", ""),
                                               "priority": rule.get("priority")}}
    return {"allowed": True}
