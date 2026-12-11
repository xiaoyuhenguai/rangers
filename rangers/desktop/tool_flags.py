"""任务级"启用工具"开关 (~/workspace/tool-flags.json)。

browser_walk=True (默认): 「▶ 开始执行」会自动先让 AI 用内嵌浏览器把目标主要功能
走查一遍(真窗口, 人可围观), 走查产物登记攻击面后再进 HTTP 阶段; 关掉则回到
纯 HTTP 自动流程。
"""
from __future__ import annotations

import json
from pathlib import Path

FLAGS_FILE = "tool-flags.json"
DEFAULTS = {"browser_walk": True}


def flags_path(ws) -> Path:
    return Path(ws) / FLAGS_FILE


def read_flags(ws) -> dict:
    flags = dict(DEFAULTS)
    try:
        data = json.loads(flags_path(ws).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k in DEFAULTS:
                if k in data and isinstance(data[k], bool):
                    flags[k] = data[k]
    except (OSError, json.JSONDecodeError):
        pass
    return flags


def write_flags(ws, flags: dict) -> dict:
    clean = {}
    for k in DEFAULTS:
        clean[k] = bool(flags.get(k, DEFAULTS[k]))
    flags_path(ws).write_text(json.dumps(clean, ensure_ascii=False), encoding="utf-8")
    return clean


def browser_walk_enabled(ws) -> bool:
    return bool(read_flags(ws).get("browser_walk", True))
