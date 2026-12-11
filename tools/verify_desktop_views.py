"""界面真机验证: 不同任务类型渲染出不同页签 / 主按钮 (Playwright, 隔离后端)。

构造一个项目 + 两个任务 (pentest / miniapp), 打开真实页面, 断言:
- pentest 任务: 有 浏览器/重发器/历史 页签 + "开始执行"按钮
- miniapp 任务: 只有 总览/对话/报告, 没有浏览器/重发器/历史, 且没有"开始执行"(显示分析说明)
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

home = Path(tempfile.mkdtemp(prefix="rangers-ui-verify-"))
os.environ["RANGERS_HOME"] = str(home)

from rangers.desktop import server as srv  # noqa: E402

srv.DEFAULT_PROJECT_ROOT = home / "projects"
srv.TEMP_ROOT = srv.DEFAULT_PROJECT_ROOT / ".temp"
srv.DEFAULT_PROJECT_ROOT.mkdir(parents=True, exist_ok=True)

from rangers.core.paths import DB_NAME  # noqa: E402
from rangers.core.state import StateRepo  # noqa: E402
from rangers.desktop.task_types import write_task_meta  # noqa: E402


def make_workspace(root: Path, name: str, type_id: str, target: str) -> Path:
    ws = root / name
    (ws / "reports").mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / DB_NAME)
    repo.create_run(target)
    repo.close()
    write_task_meta(ws, type_id)
    if type_id == "miniapp":
        (ws / "reports" / "miniapp-report.md").write_text("# 小程序报告\napi 3 个\n", encoding="utf-8")
        (ws / "reports" / "recon-summary.md").write_text("# 攻击面\n", encoding="utf-8")
    return ws


proj = srv.DEFAULT_PROJECT_ROOT / "ui-verify"
proj.mkdir(parents=True, exist_ok=True)
make_workspace(proj, "a-pentest", "pentest", "https://t.example.com")
make_workspace(proj, "b-miniapp", "miniapp", "miniapp://demo")
srv._save_registry({"projects": [{"id": "uiverify", "name": "UI 验证", "path": str(proj),
                                  "kind": "disk", "created": time.time(),
                                  "last_opened": time.time()}]})

app = srv.create_desktop_app()
port = 7966
import uvicorn  # noqa: E402

config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
server = uvicorn.Server(config)
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2.5)

FAIL: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}")
    if not ok:
        FAIL.append(label)


from playwright.sync_api import sync_playwright  # noqa: E402

with sync_playwright() as pw:
    b = pw.chromium.launch(headless=True)
    page = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
    page.goto(f"http://127.0.0.1:{port}/#/p/uiverify", wait_until="domcontentloaded")
    page.wait_for_selector(".task-item", timeout=20_000)

    def tabs_of(name: str) -> list[str]:
        page.click(f'.task-item[data-task*="{name}"]')
        page.wait_for_selector(".tabs .tab", timeout=15_000)
        page.wait_for_timeout(400)
        return page.eval_on_selector_all(".tabs .tab", "els => els.map(e => e.textContent.trim())")

    print("=== pentest 任务 ===")
    pentest_tabs = tabs_of("a-pentest")
    print("  页签:", pentest_tabs)
    for kw in ("浏览器", "重发器", "历史"):
        check(f"pentest 有 {kw} 页签", any(kw in t for t in pentest_tabs))
    check("pentest 有开始执行按钮", page.locator("#btn-run").count() == 1)

    print("=== miniapp 任务 ===")
    mini_tabs = tabs_of("b-miniapp")
    print("  页签:", mini_tabs)
    check("miniapp 页签 = 总览/对话/报告",
          all(k in " ".join(mini_tabs) for k in ("总览", "对话", "报告")))
    for kw in ("浏览器", "重发器", "历史", "事件流"):
        check(f"miniapp 无 {kw} 页签", not any(kw in t for t in mini_tabs))
    check("miniapp 无开始执行按钮", page.locator("#btn-run").count() == 0)
    hint = page.locator(".entry-hint").first
    check("miniapp 显示分析型说明", hint.count() > 0,
          (hint.inner_text()[:40] if hint.count() else ""))
    b.close()

print()
if FAIL:
    print(f"结果: {len(FAIL)} 项失败 -> {FAIL}")
    sys.exit(1)
print("结果: 界面按任务类型裁剪 全部通过")
sys.exit(0)
