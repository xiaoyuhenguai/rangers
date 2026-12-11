from __future__ import annotations

from pathlib import Path

from rangers.config import RangersConfig
from rangers.tools.ext import runner


def check_tool(cfg: RangersConfig) -> bool:
    return runner.check_tool(cfg.ext.ddddocr)


def solve(cfg: RangersConfig, image_path: Path) -> str | None:
    """ddddocr 验证码识别;工具缺失/失败返回 None,调用方降级 human-gated。"""
    if not cfg.ext.ddddocr or not image_path.is_file():
        return None
    res = runner.run_tool(cfg.ext.ddddocr, [str(image_path)], timeout=30)
    if not res["ok"]:
        return None
    return res["stdout"].strip() or None
