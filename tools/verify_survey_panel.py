"""测绘面板真机验证: 真跑一次 recon → 隔离后端 → Playwright 渲染面板 → 断言结构 + 截图。

产物: tmp/survey_panel.png (界面截图), 供人工查看效果。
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

COMPANY = os.environ.get("SURVEY_TARGET", "腾讯科技（深圳）有限公司")
home = Path(tempfile.mkdtemp(prefix="rangers-survey-"))
os.environ["RANGERS_HOME"] = str(home)

from rangers.desktop import server as srv  # noqa: E402

srv.DEFAULT_PROJECT_ROOT = home / "projects"
srv.TEMP_ROOT = srv.DEFAULT_PROJECT_ROOT / ".temp"
srv.DEFAULT_PROJECT_ROOT.mkdir(parents=True, exist_ok=True)

from rangers.core.paths import DB_NAME  # noqa: E402
from rangers.core.state import StateRepo  # noqa: E402
from rangers.desktop.task_types import write_task_meta  # noqa: E402
from rangers.modules.recon import service as recon_service  # noqa: E402

proj = srv.DEFAULT_PROJECT_ROOT / "survey-demo"
proj.mkdir(parents=True, exist_ok=True)
ws = proj / "target-company"
(ws / "reports").mkdir(parents=True, exist_ok=True)
repo = StateRepo(ws / DB_NAME)
repo.create_run(f"recon://{ws.name}")
repo.close()
write_task_meta(ws, "recon")

print(f"=== 真跑一次测绘: {COMPANY} ===")
t0 = time.time()
summaries = recon_service.run_recon([COMPANY], ws / "recon", depth=0, max_hosts=20,
                                    probe_http=False, delay=0.4, same_ip_limit=0)
print(f"  用时 {round(time.time() - t0, 1)}s | counts={summaries[0]['counts']}")
print(f"  source_errors={summaries[0]['source_errors'][:3]}")

srv._save_registry({"projects": [{"id": "surveydemo", "name": "测绘演示", "path": str(proj),
                                  "kind": "disk", "created": time.time(),
                                  "last_opened": time.time()}]})

app = srv.create_desktop_app()
port = 7971
import uvicorn  # noqa: E402

threading.Thread(target=uvicorn.Server(
    uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")).run,
    daemon=True).start()
time.sleep(2.5)

import httpx  # noqa: E402

api = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=30)
panel = api.get(f"/api/tasks/{ws}/survey").json()
print("\n=== 面板数据 ===")
print("  found:", panel.get("found"), "| target:", panel.get("target"),
      "| tabs:", [(t["key"], t["count"]) for t in panel.get("tabs", [])])
for key, card in (panel.get("cards") or {}).items():
    print(f"  卡片[{card['title']}]", " | ".join(f"{r[0]}={r[1][:24]}" for r in card["rows"]))

FAIL: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}")
    if not ok:
        FAIL.append(label)


print("\n=== Playwright 渲染验证 ===")
from playwright.sync_api import sync_playwright  # noqa: E402

shot = ROOT / "tmp" / "survey_panel.png"
with sync_playwright() as pw:
    b = pw.chromium.launch(headless=True)
    page = b.new_context(viewport={"width": 1440, "height": 950},
                         device_scale_factor=1.25).new_page()
    page.goto(f"http://127.0.0.1:{port}/#/p/surveydemo", wait_until="domcontentloaded")
    page.wait_for_selector(".task-item", timeout=20_000)
    page.click('.task-item[data-task*="target-company"]')
    page.wait_for_selector(".tabs .tab", timeout=15_000)
    tab_texts = page.eval_on_selector_all(".tabs .tab", "els => els.map(e => e.textContent.trim())")
    print("  页签:", tab_texts)
    check("测绘任务有「测绘」页签", any("测绘" in t for t in tab_texts))

    page.click('.tab[data-tab="survey"]')
    page.wait_for_selector(".survey .sv-top", timeout=25_000)
    page.wait_for_timeout(1200)

    check("搜索栏存在", page.locator(".sv-top .sv-target").count() == 1)
    check("查询/导出/配置Cookie 三按钮",
          page.locator(".sv-btn-query").count() == 1 and page.locator(".sv-btn-export").count() == 1
          and page.locator(".sv-btn-cookie").count() == 1)
    sw_labels = page.eval_on_selector_all(".sv-switch .sv-sw-label",
                                         "els => els.map(e => e.textContent.trim())")
    check("四个开关 (控股子公司/端口扫描/Web指数/代理)",
          sw_labels == ["控股子公司", "端口扫描", "Web 指数", "代理"], str(sw_labels))
    check("目标标签页存在", page.locator(".sv-tab").count() >= 1)

    cards = page.eval_on_selector_all(".sv-card .sv-card-title",
                                      "els => els.map(e => e.textContent.trim())")
    check("四张信息卡 (网站/备案/域名/企业)",
          cards == ["网站信息", "备案信息", "域名信息", "企业信息"], str(cards))

    tags = page.eval_on_selector_all(".sv-tag", "els => els.map(e => e.textContent.trim())")
    print("  分类标签:", tags)
    check("分类标签含 ICP/端口/子域名/IP反查/历史IP/分支机构/投资关系/股东关系/版权信息/APP/小程序",
          all(any(k in t for t in tags) for k in ("ICP", "端口", "子域名", "IP反查", "历史IP",
                                                  "分支机构", "投资关系", "股东关系",
                                                  "版权信息", "APP", "小程序")))
    head = page.eval_on_selector_all(".sv-table thead th", "els => els.map(e => e.textContent.trim())")
    rows = page.locator(".sv-table tbody tr").count()
    print("  当前标签表头:", head, "| 行数:", rows)
    check("表格有表头与数据行", bool(head) and rows > 0, f"rows={rows}")

    page.screenshot(path=str(shot), full_page=True)
    bp = page.locator(".sv-tag", has_text="APP").first
    if bp.count():
        bp.click(); page.wait_for_timeout(700)
        app_head = page.eval_on_selector_all(".sv-table thead th", "els => els.map(e => e.textContent.trim())")
        app_rows = page.locator(".sv-table tbody tr").count()
        print("  APP 标签表头:", app_head, "| 行数:", app_rows)
        check("切换标签后表格跟着换", app_head != head or app_rows != rows)

    # ---- 配置 Cookie 弹窗 + 检测按钮 (真打一次第三方接口) ----
    print("\n=== Cookie 配置弹窗 / 检测 ===")
    page.click(".sv-btn-cookie")
    page.wait_for_selector("[data-test]", timeout=10_000)
    test_btns = page.locator("[data-test]").count()
    check("弹窗列出三个数据源检测按钮", test_btns == 3, f"{test_btns} 个")
    first = page.locator("[data-test]").first
    first.click()
    page.wait_for_timeout(400)
    running = page.locator(".sv-test-result.run").count()
    check("点击后显示检测中状态", running >= 1)
    page.wait_for_selector(".sv-test-result.ok, .sv-test-result.bad, .sv-test-result.warn",
                           timeout=60_000)
    results = page.eval_on_selector_all(".sv-test-result",
                                        "els => els.map(e => e.className + '|' + e.textContent.trim())")
    for r in results:
        print("   ", r[:110])
    check("检测结果有明确结论 (ok/warn/bad)", any(("ok|" in r or "warn|" in r or "bad|" in r)
                                                 and len(r.split("|", 1)[1]) > 3 for r in results))
    page.screenshot(path=str(shot).replace(".png", "_cookie_dialog.png"), full_page=True)
    b.close()

print()
if FAIL:
    print(f"结果: {len(FAIL)} 项失败 -> {FAIL}")
    sys.exit(1)
print(f"结果: 测绘面板渲染 全部通过; 截图 -> {shot}")
