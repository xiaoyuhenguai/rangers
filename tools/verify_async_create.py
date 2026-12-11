"""真机验证: (1) 创建任务不卡界面 / 测绘不自动跑 (2) 总览流程按任务类型显示。

两个缺陷的现场复现 (在隔离的 RANGERS_HOME 里跑, 不碰真实项目):
- 缺陷1: 创建资产测绘任务时, POST /api/projects/<pid>/tasks 是否秒回;
  测绘**不自动打第三方** (创建后无产物/无分析), 点「测绘」页签的【查询】才后台跑,
  且阶段进度实时可见; 完成/失败都如实落状态。
- 缺陷2: 打开真实页面, 看总览「评估流程」是各任务自己的阶段
  (测绘=企业情报/备案/子域…), 而不是一律显示渗透十阶段。

用法: .venv\\Scripts\\python.exe tools/verify_async_create.py [目标域名]
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TARGET = sys.argv[1] if len(sys.argv) > 1 else "qq.com"
ANALYSIS_WAIT = 900.0

home = Path(tempfile.mkdtemp(prefix="rangers-async-verify-"))
os.environ["RANGERS_HOME"] = str(home)

from rangers.desktop import server as srv  # noqa: E402

srv.DEFAULT_PROJECT_ROOT = home / "projects"
srv.TEMP_ROOT = srv.DEFAULT_PROJECT_ROOT / ".temp"
srv.DEFAULT_PROJECT_ROOT.mkdir(parents=True, exist_ok=True)

proj = srv.DEFAULT_PROJECT_ROOT / "async-verify"
proj.mkdir(parents=True, exist_ok=True)
srv._save_registry({"projects": [{"id": "asyncverify", "name": "异步验证", "path": str(proj),
                                  "kind": "disk", "created": time.time(),
                                  "last_opened": time.time()}]})

app = srv.create_desktop_app()
port = 7971
import uvicorn  # noqa: E402

uvicorn.Server  # noqa: B018
config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
server = uvicorn.Server(config)
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2.5)

import httpx  # noqa: E402

BASE = f"http://127.0.0.1:{port}"
cli = httpx.Client(base_url=BASE, timeout=60.0)
FAIL: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}")
    if not ok:
        FAIL.append(label)


# ---- 缺陷2 的一半: 各类型流程阶段是否真的不同 (接口层) ----
print("=== 任务类型流程阶段 (接口) ===")
types = {t["type_id"]: t for t in cli.get("/api/task-types").json()}
for tid in ("pentest", "recon", "miniapp", "mobile", "sweep", "apitest"):
    labels = [s["label"] for s in types[tid]["pipeline"]]
    print(f"  {tid:8s} async_create={types[tid]['async_create']!s:5s} "
          f"pipeline={labels or '(空=渗透十阶段)'}")
check("recon 有自己的流程阶段", [s["key"] for s in types["recon"]["pipeline"]][:2] == ["intel", "icp"])
check("pentest 流程为空(前端用十阶段)", types["pentest"]["pipeline"] == [])
check("本地分析类任务自动后台跑",
      all(types[t]["async_create"] for t in ("miniapp", "mobile", "sweep")))
check("测绘不自动跑 (点查询才跑)", types["recon"]["async_create"] is False)

# ---- 缺陷1: 创建立刻返回, 且不自动测绘 ----
print(f"\n=== 缺陷1: 创建资产测绘任务 ({TARGET}) 是否卡界面/是否自动打第三方 ===")
t0 = time.time()
r = cli.post("/api/projects/asyncverify/tasks",
             json={"type_id": "recon", "form": {"target": TARGET}})
create_elapsed = time.time() - t0
check("创建请求 200", r.status_code == 200, r.text[:200])
data = r.json()
ws = Path(data["workspace"])
print(f"  创建耗时: {create_elapsed:.2f}s  analyzing={data.get('analyzing')}  ws={ws}")
check(f"创建耗时 < 3s (实测 {create_elapsed:.2f}s)", create_elapsed < 3.0)
check("创建不触发后台测绘 (analyzing=false)", data.get("analyzing") is False)

ov = cli.get(f"/api/tasks/{ws}/overview").json()
check("总览立刻可读且显示未开始", ov.get("analysis", {}).get("state") == "",
      str(ov.get("analysis")))
check("创建后没有测绘产物", not (ws / "reports" / "recon-report.md").exists())
survey0 = cli.get(f"/api/tasks/{ws}/survey").json()
check("测绘面板: 目标已回填 (用户点查询即可)", survey0.get("target") == TARGET
      and survey0.get("found") is False, f"target={survey0.get('target')!r} found={survey0.get('found')}")

# ---- 点【查询】→ 后台跑, 阶段推进 ----
print(f"\n=== 点【查询】才开跑 (后台, 最多 {ANALYSIS_WAIT:.0f}s) ===")
t1 = time.time()
q = cli.post(f"/api/tasks/{ws}/survey/requery", json={
    "target": TARGET, "holding_subsidiary": True})
query_elapsed = time.time() - t1
check("查询请求 200 且秒回", q.status_code == 200 and q.json().get("ok") is True
      and query_elapsed < 3.0, f"{q.status_code} {q.text[:120]} ({query_elapsed:.2f}s)")

stages_seen: list[str] = []
state: dict = {}
deadline = time.time() + ANALYSIS_WAIT
while time.time() < deadline:
    state = cli.get(f"/api/tasks/{ws}/overview").json().get("analysis") or {}
    label = state.get("stage_label") or state.get("stage") or state.get("state")
    if not stages_seen or stages_seen[-1] != label:
        stages_seen.append(label)
        print(f"    +{time.time() - t1:6.1f}s  {state.get('state'):9s} "
              f"[{state.get('stage_index')}/{state.get('stage_total')}] {label}")
    if state.get("state") in ("done", "failed", "interrupted"):
        break
    time.sleep(1.0)
check("后台测绘已收尾", state.get("state") == "done", str(state))
check("阶段推进记录了多个阶段", len(stages_seen) >= 3, " -> ".join(str(s) for s in stages_seen))
check("流程进度走到 6/6", state.get("stage_index") == 6, str(state.get("stage_index")))
report = ws / "reports" / "recon-report.md"
check("分析产物落在 workspace", report.is_file(), "" if report.is_file() else f"缺 {report}")

tasks = cli.get("/api/projects/asyncverify/tasks").json()
mine = next((tt for tt in tasks if tt["workspace"] == str(ws)), None)
check("任务列表带 type_id + analysis", bool(mine) and mine["type_id"] == "recon"
      and "analysis" in mine, json.dumps(mine, ensure_ascii=False)[:160] if mine else "missing")

# ---- 缺陷2 的另一半: 真页面里总览的流程 ----
print("\n=== 缺陷2: 真页面总览「评估流程」按类型显示 ===")
disk = proj / "pentest-demo"
disk.mkdir(parents=True, exist_ok=True)
cli.post("/api/projects/asyncverify/tasks",
         json={"type_id": "pentest", "form": {"target_url": "https://example.com",
                                              "name": "pentest-demo"}})
# pentest 任务名与目录必须一致: 用返回的 workspace 名再点
tasks = cli.get("/api/projects/asyncverify/tasks").json()
pentest_ws = next((t for t in tasks if t["type_id"] == "pentest"), None)
check("已建渗透任务用于对比", pentest_ws is not None)

from playwright.sync_api import sync_playwright  # noqa: E402

with sync_playwright() as pw:
    b = pw.chromium.launch(headless=True)
    page = b.new_context(viewport={"width": 1500, "height": 950}).new_page()
    page.goto(f"{BASE}/#/p/asyncverify", wait_until="domcontentloaded")
    page.wait_for_selector(".task-item", timeout=20_000)

    def pipeline_labels(ws_name: str) -> list[str]:
        page.click(f'.task-item[data-task*="{ws_name}"]')
        page.wait_for_selector(".tabs .tab", timeout=15_000)
        page.click('.tab[data-tab="overview"]')
        page.wait_for_selector("#ov-pipeline .pipe-step", timeout=15_000)
        page.wait_for_timeout(500)
        return page.eval_on_selector_all(
            "#ov-pipeline .lbl", "els => els.map(e => e.textContent.trim())")

    recon_labels = pipeline_labels(ws.name)
    print("  测绘任务流程:", recon_labels)
    check("测绘任务显示自己的阶段",
          recon_labels == ["企业情报", "备案/反查", "子域名", "同IP反查", "存活指纹", "候选清单"],
          str(recon_labels))
    check("测绘任务不再显示渗透十阶段", "攻击面" not in recon_labels and "CVE" not in recon_labels)
    chip = page.inner_text("#ov-stage")
    print("  测绘任务状态:", chip.strip())
    check("测绘任务显示分析完成 (非渗透阶段名)", "已完成" in chip or "分析" in chip, chip.strip())

    # 测绘页签: 目标已回填, 点【查询】按钮存在 (创建不自动跑)
    page.click('.tab[data-tab="survey"]')
    page.wait_for_selector("#sv-target", timeout=15_000)
    page.wait_for_timeout(400)
    filled = page.input_value("#sv-target")
    print("  测绘页签输入框:", repr(filled))
    check("测绘页签目标已回填", filled == TARGET, repr(filled))
    check("测绘页签有【查询】按钮", page.locator("#sv-query").count() == 1)

    if pentest_ws:
        pentest_labels = pipeline_labels(pentest_ws["name"])
        print("  渗透任务流程:", pentest_labels)
        check("渗透任务仍是十阶段", pentest_labels[:2] == ["攻击面", "CVE"] and len(pentest_labels) == 10,
              str(pentest_labels))
    b.close()

cli.close()
print()
if FAIL:
    print(f"结果: {len(FAIL)} 项失败 -> {FAIL}")
    sys.exit(1)
print("结果: 创建秒回 + 后台推进 + 按类型显示流程 全部通过")
sys.exit(0)
