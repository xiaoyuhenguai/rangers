"""mobile 编排层: APK 静态分析 → 报告 (CLI / 桌面共用)。"""
from __future__ import annotations

from pathlib import Path

from rangers.modules.mobile import analyze


def run_apk(apk: Path, out_base: Path, name: str | None = None, progress=None) -> dict:
    """一步到位: APK 静态分析 + 报告, 产物落 out_base/<名>/。

    `progress(阶段名)` 可选: unpack → manifest → secrets → hosts → report。
    """
    apk = Path(apk)
    stem = name or apk.stem
    out_dir = Path(out_base) / stem
    result = analyze.analyze_apk(apk, progress=progress)
    if progress is not None:
        try:
            progress("report")
        except Exception:
            pass
    report = analyze.write_report(out_dir, stem, result)
    return {"name": stem, "source": str(apk), "out_dir": str(out_dir),
            "report": str(report), **result}
