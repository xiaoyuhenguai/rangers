"""一键打包 Rangers → 免安装目录 + (可选) Inno Setup 安装包。

用法:
    .venv\\Scripts\\python.exe tools/pack/build_win.py                # 构建 dist/Rangers/
    .venv\\Scripts\\python.exe tools/pack/build_win.py --with-installer  # 再编译安装包
    .venv\\Scripts\\python.exe tools/pack/build_win.py --zip          # 再压一个 zip

做的事 (每一步都打印实情, 不猜):
1. 检查 PyInstaller (缺了就提示 pip install pyinstaller);
2. PyInstaller 构建 onedir (Rangers.exe + rangers-cli.exe + _internal/);
3. 拷入内置浏览器内核 browsers/chromium-<rev> (+ffmpeg) —— 版本按包内 playwright 的
   browsers.json 取, 只带 chromium 不带 headless shell (无头走 channel=chromium 新无头模式);
4. 拷入只读资源 references/ 与 data/ (指纹/默认口令), 清掉联网缓存等生成物;
5. 写一份 rangers.toml: 默认清空数据源 cookie 与模型 key;
6. 建好可写目录 projects/ workspace/ rangers-home/ logs/ 并放一份使用说明;
7. 可选: 跑一遍 dist 内 exe 的自检 (`Rangers.exe --selftest`);
8. 可选: 压缩包 / Inno Setup 安装包 (含开始菜单与桌面快捷方式)。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "dist"
APP = DIST / "Rangers"
BUILD = ROOT / "build" / "pack"
PACK = ROOT / "tools" / "pack"

# 打进去的浏览器内核 (版本从包内 playwright 的 browsers.json 读, 不写死)
BROWSER_WANTED = ("chromium", "ffmpeg")
SKIP_DATA = ("cve-cache.sqlite", "vulnify", "__pycache__")

README_TEXT = """Rangers — 开箱即用的自主渗透测试平台
=====================================

一、怎么启动
  双击 Rangers.exe 即可 (无需安装 Python)。

  · 首次使用: 左下角 ⚙ 设置 → 模型厂商 → 填 API Key。
  · 命令行: 在这个目录开 PowerShell, 运行  .\\Rangers.exe recon run example.com
            或直接用  .\\rangers-cli.exe --help
  · 自检 (装完想确认环境没问题):  .\\Rangers.exe --selftest

二、目录说明 (全部是相对路径, 整个目录拷到哪都行)
  Rangers.exe / rangers-cli.exe   主程序 (界面 / 命令行)
  _internal\\                      Python 运行时与依赖 (不要删)
  browsers\\                       内置 chromium 内核 (真窗口走查 / 无头都用它)
  references\\  data\\              智能体知识库、指纹与默认口令
  rangers.toml                    配置: 模型 key 与数据源 cookie 请用界面填
  rangers-home\\                   你的设置 (项目列表 / key), 想重置就删掉这个目录
  projects\\                       默认项目目录 (任务与工作区都建在这里)
  workspace\\                      CLI 建的工作区
  logs\\                           日志 (无控制台运行时的输出)

三、数据源说明
  资产测绘会用到 风鸟 / 爱站 / 站长之家, 使用前在
  「资产测绘 → 配置 Cookie」里粘贴新的, 旁边有【检测】按钮可以验活。

四、安全提醒
  本工具只允许对**已获得授权**的目标使用。扫描/探测行为由你配置的开关决定;
  资产测绘任务创建后不会自动执行, 需要你在「测绘」页签点【查询】才开跑。
"""


def log(msg: str) -> None:
    print(f"[pack] {msg}", flush=True)


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    log("$ " + " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, check=False, **kw)


# ---- 1. 前置检查 ----

def ensure_pyinstaller() -> None:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        log("缺少 PyInstaller, 正在安装 (仅开发机需要)…")
        _run([sys.executable, "-m", "pip", "install", "pyinstaller"], check=True)
    import PyInstaller

    log(f"PyInstaller {PyInstaller.__version__}")


# ---- 3. 内置浏览器内核 ----

def expected_browsers() -> dict[str, str]:
    from playwright._impl._driver import compute_driver_executable

    _node, cli = compute_driver_executable()
    data = json.loads((Path(cli).parent / "browsers.json").read_text(encoding="utf-8"))
    return {b["name"]: b["revision"] for b in data["browsers"]}


def copy_browsers() -> list[str]:
    src_root = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    revs = expected_browsers()
    dest_root = APP / "browsers"
    dest_root.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for name in BROWSER_WANTED:
        if name == "chromium":
            dirs = [f"chromium-{revs['chromium']}"]
        elif name == "ffmpeg":
            dirs = [f"ffmpeg-{revs['ffmpeg']}"]
        else:
            dirs = []
        for dir_name in dirs:
            src = src_root / dir_name
            if not src.is_dir():
                raise SystemExit(
                    f"本机没有 {dir_name}: 先跑 .venv\\Scripts\\python.exe -m playwright install chromium")
            dst = dest_root / dir_name
            if dst.is_dir() and (dst / ".packed").is_file():
                log(f"浏览器内核 {dir_name} 已就位, 跳过拷贝")
                copied.append(dir_name)
                continue
            if dst.is_dir():
                shutil.rmtree(dst, ignore_errors=True)
            log(f"拷入浏览器内核 {dir_name} "
                f"(约 {(sum(f.stat().st_size for f in src.rglob('*') if f.is_file()) / 1e6):.0f} MB)…")
            shutil.copytree(src, dst)
            (dst / ".packed").write_text(dir_name, encoding="utf-8")   # 下次跳过拷贝的标记
            copied.append(dir_name)
    return copied


# ---- 4. 只读资源 ----

def copy_resources(*, public: bool = False) -> list[str]:
    """public=True 时用 publicize.py 导出的公开版 references（不含 payload/私有知识）。"""
    copied: list[str] = []
    for rel in ("references", "data"):
        src = ROOT / rel
        if public and rel == "references":
            from publicize import publicize  # 同目录
            src = ROOT / "dist" / "public" / "references"
            publicize(ROOT / "dist" / "public")
            print(f"  references → 公开版 {src}")
        if not src.is_dir():
            continue
        dst = APP / rel
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*SKIP_DATA))
        copied.append(rel)
    return copied


# ---- 5. 配置: 默认清空 cookie 与模型 key ----

def _toml_value(value) -> str:
    from datetime import date, datetime, time as datetime_time
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (date, datetime, datetime_time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f'{json.dumps(k)} = {_toml_value(v)}' for k, v in value.items()) + " }"
    raise TypeError(f"Unsupported TOML type: {type(value).__name__}")


def write_config(*, include_source_cookies: bool = False) -> dict:
    source = ROOT / "rangers.toml"
    target = APP / "rangers.toml"
    info = {"source": str(source), "cookies": [], "keys_cleared": []}
    if not source.is_file():
        log("仓库里没有 rangers.toml → 写一份默认模板")
        from rangers.config import DEFAULT_CONFIG_TEXT

        text = DEFAULT_CONFIG_TEXT
    else:
        text = source.read_text(encoding="utf-8")
    import tomllib
    data = tomllib.loads(text)

    def sanitize(value):
        if isinstance(value, dict):
            for key in value:
                if key == "api_key":
                    value[key] = ""
                    info["keys_cleared"].append(key)
                else:
                    sanitize(value[key])
        elif isinstance(value, list):
            for item in value:
                sanitize(item)

    sanitize(data)
    if not include_source_cookies:
        for item in data.get("sources", {}).values():
            if isinstance(item, dict) and "cookie" in item:
                item["cookie"] = ""
    # Regeneration also removes comments containing old credentials.
    import re
    def key_text(key):
        return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else json.dumps(key)

    lines = []
    def emit_table(table, path=()):
        if path:
            lines.append("[" + ".".join(key_text(k) for k in path) + "]")
        for key, value in table.items():
            if not isinstance(value, dict):
                lines.append(f'{key_text(key)} = {_toml_value(value)}')
        for key, value in table.items():
            if isinstance(value, dict):
                emit_table(value, (*path, key))
    emit_table(data)
    generated = "\n".join(lines) + "\n"
    if json.dumps(tomllib.loads(generated), sort_keys=True, default=str) != json.dumps(data, sort_keys=True, default=str):
        raise ValueError("Distribution configuration round-trip failed")
    target.write_text(generated, encoding="utf-8")
    info["cookies"] = [name for name in ("aizhan", "chinaz", "riskbird")
                       if ((data.get("sources") or {}).get(name) or {}).get("cookie")]
    log(f"配置已生成: 清空 api_key {len(info['keys_cleared'])} 处, "
        f"保留 cookie: {', '.join(info['cookies']) or '无'}")
    return info


def make_dirs_and_readme() -> None:
    for name in ("projects", "workspace", "rangers-home", "logs"):
        (APP / name).mkdir(parents=True, exist_ok=True)
    (APP / "使用说明.txt").write_text(README_TEXT, encoding="utf-8")
    # 装完就能看到项目目录在哪
    (APP / "projects" / "（任务会建在这个目录下）.txt").write_text(
        "每个任务 = 这个目录下的一个子文件夹 (含独立的 pentest-state.sqlite 状态库)。\n",
        encoding="utf-8")


# ---- 7. 自检 ----

def selftest(exe: Path) -> bool:
    log(f"跑一遍 {exe.name} --selftest …")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run([str(exe), "--selftest"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=900, env=env)
    print(proc.stdout or "")
    if proc.stderr:
        print(proc.stderr)
    return proc.returncode == 0


# ---- 8. 分发 ----

def make_zip(version: str) -> Path:
    out = DIST / f"Rangers-{version}-win64-portable.zip"
    if out.exists():
        out.unlink()
    log(f"压缩 {out.name} …")
    shutil.make_archive(str(out.with_suffix("")), "zip", root_dir=DIST, base_dir="Rangers")
    return out


def find_iscc() -> Path | None:
    for candidate in (
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe",
        Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"),
        Path("C:/Program Files/Inno Setup 6/ISCC.exe"),
    ):
        if candidate.is_file():
            return candidate
    found = shutil.which("iscc") or shutil.which("ISCC")
    return Path(found) if found else None


def build_installer(version: str) -> Path | None:
    iscc = find_iscc()
    if iscc is None:
        log("没找到 Inno Setup (ISCC.exe) → 跳过安装包。")
        log("  装一次即可:  winget install --id JRSoftware.InnoSetup -e --scope user")
        log("  或下载 https://jrsoftware.org/isdl.php 选 'Install for me only'")
        return None
    log(f"用 {iscc} 编译安装包 …")
    proc = _run([str(iscc),
                 f"/DMyAppVersion={version}",
                 f"/DDistDir={APP}",
                 f"/DOutDir={DIST / 'installer'}",
                 str(PACK / "rangers.iss")],
                cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                errors="replace")
    print(proc.stdout or "")
    if proc.returncode != 0:
        print(proc.stderr or "")
        log("安装包编译失败")
        return None
    out = DIST / "installer" / f"Rangers-{version}-win64-setup.exe"
    return out if out.is_file() else None


def dir_size(path: Path) -> float:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) / 1e6


def main() -> int:
    ap = argparse.ArgumentParser(description="打包 Rangers")
    ap.add_argument("--with-installer", action="store_true", help="编译 Inno Setup 安装包")
    ap.add_argument("--zip", action="store_true", help="额外压一个 zip")
    ap.add_argument("--no-selftest", action="store_true", help="跳过打包后自检")
    ap.add_argument("--skip-pyinstaller", action="store_true", help="复用已有 build 产物 (调试用)")
    ap.add_argument("--include-source-cookies", action="store_true", help="显式携带数据源 Cookie (默认清空)")
    ap.add_argument("--public", action="store_true",
                    help="开源公开版: 参考资料先经 publicize 清洗(去 payload/私有知识), 并跑 check_public 校验")
    args = ap.parse_args()

    started = time.time()
    from rangers import __version__ as version

    log(f"Rangers {version} → {DIST}")
    ensure_pyinstaller()

    if not args.skip_pyinstaller:
        # 只清 Python 构建缓存, 不动 dist 里的资源 (浏览器内核拷贝很慢)
        for cache in (ROOT / "rangers" / "__pycache__", ROOT / "build" / "pack"):
            shutil.rmtree(cache, ignore_errors=True)
        proc = _run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
                     "--distpath", str(DIST), "--workpath", str(BUILD),
                     str(PACK / "rangers.spec")], cwd=str(ROOT))
        if proc.returncode != 0 or not (APP / "Rangers.exe").is_file():
            log("PyInstaller 构建失败")
            return 1
    if not (APP / "Rangers.exe").is_file():
        log(f"没有找到 {APP / 'Rangers.exe'}")
        return 1

    browsers = copy_browsers()
    if args.public:
        sys.path.insert(0, str(PACK))
        from check_public import files_under, scan   # noqa: E402
        scan_result = scan(files_under(ROOT / "dist" / "public"), base=ROOT / "dist" / "public")
        if scan_result["block"]:
            log(f"公开版自检失败: {len(scan_result['block'])} 处不该公开的内容, 已中止")
            for row in scan_result["block"][:5]:
                log(f"  {row['file']}:{row['line']} [{row['rule']}]")
            return 1
    resources = copy_resources(public=args.public)
    cfg = write_config(include_source_cookies=args.include_source_cookies)
    make_dirs_and_readme()
    log(f"目录内容: browsers={browsers} resources={resources} "
        f"cookie={cfg['cookies']} 大小={dir_size(APP):.0f} MB")

    ok = True
    if not args.no_selftest:
        ok = selftest(APP / "Rangers.exe")
        if not ok:
            log("自检失败 — 安装包不完整, 先修好再分发")
    if args.zip:
        log(f"zip: {make_zip(version).name}")
    installer = None
    if args.with_installer:
        installer = build_installer(version)
        if installer:
            log(f"安装包: {installer} ({installer.stat().st_size / 1e6:.0f} MB)")

    log(f"完成, 用时 {time.time() - started:.0f}s")
    log(f"免安装版: {APP} ({dir_size(APP):.0f} MB)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
