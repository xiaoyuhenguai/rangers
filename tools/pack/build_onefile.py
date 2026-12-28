"""构建单文件 exe (PyInstaller onefile) → dist-onefile/Rangers.exe。

用法:
    .venv\\Scripts\\python.exe tools/pack/build_onefile.py
    .venv\\Scripts\\python.exe tools/pack/build_onefile.py --selftest
    .venv\\Scripts\\python.exe tools/pack/build_onefile.py --skip-build --selftest   # 只验已有产物

与 onedir 打包 (build_win.py) 的区别:
- 单文件: 一个 ~100MB 的 Rangers.exe, 内置 references/ 与 data/; 每次启动解压到
  %TEMP%\\_MEIxxxx (~8-16 秒, 这是 onefile 的固有代价);
- 浏览器内核 (chromium) 不内嵌: 优先用 exe 旁的 browsers/, 否则复用系统
  %LOCALAPPDATA%\\ms-playwright; 两者都没有时浏览器类功能不可用 (HTTP/报告等不受影响);
- 配置与状态在 exe 旁边: rangers-home/ projects/ workspace/ logs/ (首次启动自动建)。
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "tools" / "pack" / "rangers_onefile.spec"
DIST = ROOT / "dist-onefile"
BUILD = ROOT / "build" / "onefile"


def build() -> int:
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
           "--distpath", str(DIST), "--workpath", str(BUILD), str(SPEC)]
    print("[onefile] $ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=str(ROOT), check=False).returncode


def selftest_exe() -> int:
    exe = DIST / "Rangers.exe"
    if not exe.is_file():
        print(f"[onefile] 没有找到 {exe}")
        return 1
    with tempfile.TemporaryDirectory(prefix="rangers-onefile-") as tmp:
        target = Path(tmp) / "Rangers.exe"
        shutil.copy2(exe, target)
        print(f"[onefile] 干净目录自检: {target} ({exe.stat().st_size / 1e6:.0f} MB)", flush=True)
        started = time.time()
        proc = subprocess.run([str(target), "--selftest"], cwd=tmp, check=False)
        print(f"[onefile] 自检退出码 {proc.returncode}, 用时 {time.time() - started:.0f}s")
        return proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser(description="构建 Rangers 单文件 exe")
    ap.add_argument("--selftest", action="store_true", help="构建后在干净目录跑一遍自检")
    ap.add_argument("--skip-build", action="store_true", help="跳过构建, 只做自检 (验已有产物)")
    args = ap.parse_args()

    if not args.skip_build:
        code = build()
        if code != 0:
            print("[onefile] PyInstaller 构建失败")
            return code
        exe = DIST / "Rangers.exe"
        if not exe.is_file():
            print("[onefile] 构建结束但没有产物")
            return 1
        print(f"[onefile] 产物: {exe} ({exe.stat().st_size / 1e6:.0f} MB)")

    if args.selftest:
        return selftest_exe()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
