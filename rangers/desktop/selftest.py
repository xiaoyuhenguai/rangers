"""打包自检: 一条命令验完"这个包是不是真的能用"。

用法 (源码或安装包都一样):

    Rangers.exe --selftest            # 界面版 exe 也能跑, 不弹窗口
    .venv\\Scripts\\python.exe -m rangers.desktop.selftest

检查项 (每项都真做一遍, 不是只看文件在不在):
1. 路径基准: exe 目录 / rangers-home / 浏览器内核目录, 是否都是包内相对路径;
2. 配置: 找到哪个 rangers.toml, 模型 key 有没有 (只报有无, 不打印密钥);
3. 只读资源: references/ (知识库) 与 data/ (指纹/默认口令);
4. 依赖导入: fastapi/uvicorn/langgraph/langchain/pywebview/playwright/Crypto;
5. 界面后端: create_desktop_app() + TestClient 真跑 /api/task-types 与首页静态资源;
6. 浏览器内核: playwright 真启动一次无头 chromium (随包内核可用性);
7. 状态库: StateRepo 建库/建 run/读写事件;
8. 模块自检: miniapp 解析 (含 V1MM 需要的 pycryptodome) 与 mobile manifest 解析。
"""
from __future__ import annotations

import sys
import tempfile
import traceback
from pathlib import Path


def _check(label: str, fn) -> tuple[bool, str]:
    try:
        detail = fn()
        return True, ("" if detail is None else str(detail))
    except Exception as exc:                      # noqa: BLE001 - 自检要报告一切失败
        return False, f"{type(exc).__name__}: {exc}"


def _child_cmd(flag: str) -> list[str]:
    """用"自己"再跑一个子进程 (打包后 sys.executable 就是 exe, 不能再 `-c`/`-m`)。"""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--selftest", flag]
    return [sys.executable, "-m", "rangers.desktop.selftest", flag]


def run_browser_only() -> int:
    """子进程入口: 只真启动一次无头 chromium 并打印结果。"""
    from rangers.tools.browser_live import BROWSER

    st = BROWSER.engine_status()
    if not st.get("playwright"):
        print("playwright 不可用")
        return 1
    if not st.get("has_builtin") and not st.get("has_system"):
        print("既没有内置内核也没有系统浏览器")
        return 1
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception:
            # 只带 chromium (无 headless shell) 的安装包走这条: 新无头模式
            browser = pw.chromium.launch(headless=True, channel="chromium")
        try:
            page = browser.new_page()
            page.set_content("<h1 id=t>rangers</h1>")
            text = page.inner_text("#t")
            if text != "rangers":
                print(f"页面内容异常: {text!r}")
                return 1
            version = browser.version
        finally:
            browser.close()
    print(f"无头启动成功 chromium {version} "
          f"(内核: {'随包' if st.get('bundled') else '本机'})")
    return 0


def _configure_utf8() -> None:
    """输出统一 UTF-8。

    打包版在中文 Windows 上默认 GBK: 打印带替换符的文本会直接抛
    UnicodeEncodeError 把自检打断 (实测踩过), 子进程输出也要能按 UTF-8 读回来。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


class _Tee:
    """把自检输出同时写进 stdout 与 logs/selftest.log (双击运行时没有控制台)。"""

    def __init__(self, log_path: Path | None):
        self.log_path = log_path
        self.lines: list[str] = []

    def __call__(self, msg: str = "") -> None:
        self.lines.append(str(msg))
        print(msg)
        self.flush()

    def flush(self) -> None:
        if self.log_path is None:
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.log_path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")
        except OSError:
            pass


def run_selftest(verbose: bool = True) -> int:
    from rangers.core.frozen import logs_dir

    results: list[tuple[str, bool, str]] = []
    say = _Tee(logs_dir() / "selftest.log")

    def check(label: str, fn) -> None:
        ok, detail = _check(label, fn)
        results.append((label, ok, detail))
        if verbose:
            mark = "OK  " if ok else "FAIL"
            say(f"  [{mark}] {label}{' — ' + detail if detail else ''}")

    say("=== Rangers 安装包自检 ===")

    from rangers.core import frozen
    from rangers.core.paths import data_root, project_root, rangers_home, workspace_root

    say(f"  运行方式: {'打包 (PyInstaller)' if frozen.is_frozen() else '源码'}")
    say(f"  程序目录: {frozen.app_dir()}")
    say(f"  资源目录: {frozen.bundle_dir()}")
    say(f"  用户状态: {rangers_home()}")
    say(f"  浏览器内核: {frozen.browsers_dir()} "
        f"({'已随包携带' if frozen.bundled_browser_available() else '未随包'})")

    def path_layout() -> str:
        base = str(frozen.app_dir())
        bundle = str(frozen.bundle_dir())
        if frozen.is_frozen():
            for p in (project_root(), rangers_home(), workspace_root(), data_root()):
                root = str(p)
                # 单文件 (onefile) 的只读资源落在 _MEIPASS (bundle_dir), onedir 在 exe 旁
                if not (root.startswith(base) or root.startswith(bundle)):
                    raise AssertionError(f"{p} 不在程序目录或包内 (打包后必须用相对路径)")
        return f"项目根={project_root()}"

    check("路径基准都在包内", path_layout)

    def config_check() -> str:
        from rangers.config import find_config_file, load_config

        path = find_config_file()
        if path is None:
            return "未找到 rangers.toml (用内置默认值)"
        cfg = load_config()
        provider = cfg.llm.providers.get(cfg.llm.default_provider)
        has_key = bool((provider.api_key if provider else "") or "")
        cookies = [n for n in ("aizhan", "chinaz", "riskbird") if cfg.source_cookie(n)]
        return (f"{path} | 模型 key: {'已配置' if has_key else '未配置(界面里填)'} | "
                f"数据源 cookie: {', '.join(cookies) or '无'}")

    check("配置文件", config_check)

    def resources() -> str:
        refs = frozen.references_dir() if frozen.is_frozen() else project_root() / "references"
        knowledge = sorted(refs.glob("knowledge/[0-9]*.md")) if refs.is_dir() else []
        methods = sorted(refs.glob("methodology/*.md")) if refs.is_dir() else []
        data = data_root()
        fps = list(data.glob("**/*.json")) if data.is_dir() else []
        # 开源版不带私有 knowledge/ 目录, 只带 methodology → 两者有一个就算通过
        if not (knowledge or methods):
            raise AssertionError(f"references 下没有知识内容 (knowledge/methodology): {refs}")
        if not fps:
            raise AssertionError(f"data 目录没有指纹/规则 json: {data}")
        label = f"知识库 {len(knowledge)} 篇" if knowledge else f"方法论 {len(methods)} 篇"
        return f"{label} · data {len(fps)} 个 json"

    check("随包只读资源", resources)

    def imports() -> str:
        import fastapi          # noqa: F401
        import uvicorn          # noqa: F401
        import webview          # noqa: F401
        import langgraph        # noqa: F401
        import langchain_core   # noqa: F401
        import langchain_openai  # noqa: F401
        import playwright       # noqa: F401
        from Crypto.Cipher import AES  # noqa: F401
        from rangers.graph.build import build_app  # noqa: F401

        def ver(name: str, module=None) -> str:
            try:
                from importlib.metadata import version

                return version(name)
            except Exception:
                return getattr(module, "__version__", "?") if module else "?"

        return (f"fastapi {ver('fastapi', fastapi)} · langgraph {ver('langgraph', langgraph)} · "
                f"pywebview {ver('pywebview', webview)} · playwright {ver('playwright', playwright)}")

    check("关键依赖导入 (含 langgraph/编排)", imports)

    def ui_backend() -> str:
        from fastapi.testclient import TestClient

        from rangers.desktop.server import create_desktop_app

        client = TestClient(create_desktop_app())
        types = client.get("/api/task-types")
        if types.status_code != 200:
            raise AssertionError(f"/api/task-types -> {types.status_code}")
        ids = {t["type_id"] for t in types.json()}
        index = client.get("/")
        if index.status_code != 200 or "rangers" not in index.text.lower():
            raise AssertionError(f"首页静态资源异常 -> {index.status_code}")
        js = client.get("/app.js")
        if js.status_code != 200:
            raise AssertionError(f"/app.js -> {js.status_code}")
        return f"任务类型 {len(ids)} 个 · 首页/app.js 可服务"

    check("界面后端 (FastAPI + 静态资源)", ui_backend)

    def browser() -> str:
        """在**子进程**里真启动一次 chromium (隔离 playwright 的事件循环, 避免退出噪音)。"""
        import subprocess

        cmd = _child_cmd("--browser-only")
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=240,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        detail = lines[-1] if lines else (proc.stderr or "").strip()[-200:]
        if proc.returncode != 0:
            raise AssertionError(detail or f"子进程退出码 {proc.returncode}")
        return detail

    check("浏览器内核真启动", browser)

    def state_db() -> str:
        from rangers.core.paths import DB_NAME
        from rangers.core.state import StateRepo

        with tempfile.TemporaryDirectory() as tmp:
            repo = StateRepo(Path(tmp) / DB_NAME)
            try:
                repo.create_run("https://selftest.local")
                repo.add_event("selftest", {"ok": True})
                kinds = [e["kind"] for e in repo.list_events(limit=5)]
                if "selftest" not in kinds:
                    raise AssertionError(f"事件未落库: {kinds}")
                return f"sqlite ok ({DB_NAME})"
            finally:
                repo.close()

    check("状态库读写", state_db)

    def parsers() -> str:
        from rangers.modules.miniapp import wxapkg
        from rangers.modules.mobile import axml

        try:
            wxapkg.parse_index(b"not a package")
        except ValueError:
            pass
        else:
            raise AssertionError("wxapkg 解析未按预期拒绝垃圾数据")
        try:
            axml.parse_axml(b"\x00\x01\x02")
        except Exception:
            pass                                # 拒绝非法数据即可 (异常类型不限)
        return "wxapkg / axml 解析器可加载"

    check("解析器 (小程序/APP)", parsers)

    failed = [label for label, ok, _ in results if not ok]
    say("")
    if failed:
        say(f"结果: {len(failed)}/{len(results)} 项失败 -> {failed}")
        say(f"日志: {say.log_path}")
        return 1
    say(f"结果: 全部 {len(results)} 项通过")
    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_utf8()
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--browser-only" in argv:
        return run_browser_only()
    verbose = "--quiet" not in argv
    try:
        return run_selftest(verbose=verbose)
    except Exception:                            # noqa: BLE001 - 自检自身的崩溃也要报出来
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
