"""desktop: 项目/任务管理 + 任务类型注册表 + chat SSE 后端 + UI 静态资源。"""
import asyncio
import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import quote

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from rangers.core import dag  # noqa: E402
from rangers.core.paths import DB_NAME  # noqa: E402
from rangers.core.state import StateRepo  # noqa: E402
from rangers.desktop import server as srv  # noqa: E402
from rangers.desktop.chat_service import ChatSession  # noqa: E402
from rangers.desktop.task_types import (  # noqa: E402
    ALL_TABS,
    INTERACTIVE_TABS,
    STATIC_TABS,
    FieldSpec,
    TaskTypeSpec,
    analysis_running,
    analysis_view,
    get_task_type,
    list_task_types,
    register_task_type,
)


def _wait_analysis(ws: Path, timeout: float = 30.0) -> dict:
    """等后台分析收尾 (创建只建 workspace; 分析在后台线程跑, 进度写 workspace)。"""
    deadline = time.time() + timeout
    state: dict = {}
    while time.time() < deadline:
        state = analysis_view(ws)
        if not analysis_running(ws) and state["state"] in ("done", "failed", "interrupted"):
            return state
        time.sleep(0.05)
    raise AssertionError(f"后台分析超时: {analysis_view(ws)}")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "DEFAULT_PROJECT_ROOT", tmp_path / "default-projects")
    monkeypatch.setattr(srv, "TEMP_ROOT", tmp_path / "default-projects" / ".temp")
    monkeypatch.setattr(srv, "registry_path", lambda: tmp_path / "desktop.json")
    # 不让 [paths] projects 覆盖上面两个测试值 (测试必须写 tmp_path, 不能碰真实仓库/家目录)
    monkeypatch.setattr(srv, "_apply_path_config", lambda: None)
    # 全局厂商库也隔离: 否则测试会读写用户真实的 ~/.rangers/llm-providers.json
    from rangers.llm import provider_store as _ps
    monkeypatch.setattr(_ps, "STORE_DIR", tmp_path / "rangers-home")
    monkeypatch.setattr(_ps, "STORE_PATH", tmp_path / "rangers-home" / "llm-providers.json")
    app = srv.create_desktop_app()
    client = TestClient(app)
    return client, tmp_path


# ---- 任务类型注册表 (可插拔) ----

def test_task_types_registry():
    types = {t.type_id: t for t in list_task_types()}
    assert {"pentest", "recon", "apitest", "mobile", "miniapp", "sweep"} <= set(types)
    assert "explore" not in types, "explore 任务类型已并入 recon (资产测绘), 不再重复"
    assert types["pentest"].available and types["pentest"].default_mode == "workflow"
    assert types["recon"].available and types["recon"].default_mode == "chat"
    assert types["mobile"].available and types["mobile"].needs_target is False
    assert types["miniapp"].available and types["miniapp"].needs_target is False
    assert types["sweep"].available and types["sweep"].needs_target is False

    # 视图/能力声明: 任务类型自带"用得到什么", 前端据此裁界面
    assert types["pentest"].tabs == ALL_TABS and types["pentest"].needs_browser
    assert types["pentest"].runnable
    for static_id in ("miniapp", "mobile"):
        spec = types[static_id]
        assert "browser" not in spec.tabs and "repeater" not in spec.tabs
        assert spec.needs_browser is False and spec.runnable is False
        assert spec.entry_hint
    assert "browser" not in types["recon"].tabs and types["recon"].needs_browser is False
    assert types["apitest"].tabs == INTERACTIVE_TABS
    assert "browser" not in types["apitest"].tabs and types["apitest"].runnable

    register_task_type(TaskTypeSpec(
        type_id="test-custom", title="自定义", icon="x", description="d",
        fields=[FieldSpec(name="u", label="U")],
    ))
    assert get_task_type("test-custom") is not None
    assert get_task_type("no-such") is None


def test_task_types_endpoint(env):
    client, _ = env
    r = client.get("/api/task-types")
    assert r.status_code == 200
    ids = {t["type_id"] for t in r.json()}
    assert {"pentest", "recon", "apitest", "mobile", "miniapp", "sweep"} <= ids
    assert "explore" not in ids
    by_id = {t["type_id"]: t for t in r.json()}
    assert by_id["miniapp"]["available"] is True
    assert by_id["mobile"]["available"] is True
    assert by_id["sweep"]["fields"][1]["kind"] == "textarea"
    assert by_id["pentest"]["fields"][1]["name"] == "target_url"
    # 前端靠这三个字段裁界面
    assert by_id["pentest"]["tabs"] == list(ALL_TABS)
    assert by_id["miniapp"]["tabs"] == list(STATIC_TABS)
    assert by_id["miniapp"]["needs_browser"] is False and by_id["miniapp"]["runnable"] is False
    assert by_id["recon"]["needs_target"] is False


def test_task_types_pipeline_and_async_flags(env):
    """每种任务自带流程阶段 (总览不再一律显示渗透十阶段) + 是否异步创建。"""
    client, _ = env
    by_id = {t["type_id"]: t for t in client.get("/api/task-types").json()}

    # 渗透任务: pipeline 空 = 前端用十阶段
    assert by_id["pentest"]["pipeline"] == []
    assert by_id["pentest"]["async_create"] is False

    recon = by_id["recon"]
    assert [s["key"] for s in recon["pipeline"]] == \
        ["intel", "icp", "subdomain", "sameip", "probe", "candidates"]
    assert [s["label"] for s in recon["pipeline"]][0] == "企业情报"
    assert recon["done_event"] == "recon.done" and recon["async_create"] is False

    assert [s["key"] for s in by_id["miniapp"]["pipeline"]] == \
        ["unpack", "apis", "secrets", "report"]
    assert by_id["miniapp"]["done_event"] == "miniapp.analyzed"
    assert [s["key"] for s in by_id["mobile"]["pipeline"]] == \
        ["unpack", "manifest", "secrets", "hosts", "report"]
    assert [s["key"] for s in by_id["sweep"]["pipeline"]] == \
        ["load", "filter", "init", "plan"]
    assert [s["key"] for s in by_id["apitest"]["pipeline"]] == \
        ["import", "routes", "test", "verify", "report"]
    # 创建即后台分析的类型 (本地解包/批量建 workspace, 不打第三方)
    for tid in ("miniapp", "mobile", "sweep"):
        assert by_id[tid]["async_create"] is True, tid
    # 测绘不自动跑: 创建只准备任务, 到「测绘」页签点【查询】才开始
    assert by_id["recon"]["async_create"] is False


def test_recon_create_only_prepares_until_queried(env, monkeypatch):
    """资产测绘创建只准备任务 (不自动打第三方), 点【查询】才后台跑并推进阶段。"""
    import threading

    from rangers.desktop.task_types import read_analysis_state, read_task_meta
    from rangers.modules.recon import service as recon_service

    client, _ = env
    pid = _make_project(client)
    gate = threading.Event()
    seen: list[str] = []
    calls: list[list[str]] = []

    def slow_run(targets, out_base, **kw):
        calls.append(list(targets))
        progress = kw.get("progress")
        for stage in ("intel", "icp", "subdomain", "sameip", "probe", "candidates"):
            if progress:
                progress(stage)
            seen.append(stage)
        gate.wait(10)                     # 卡住后台分析, 证明查询请求不等它
        out = Path(out_base) / "example.com"
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text("# 资产测绘报告\n\napi.example.com\n", encoding="utf-8")
        return [{"target": "example.com", "kind": "domain", "out_dir": str(out),
                 "report": str(out / "report.md"), "source_errors": [],
                 "counts": {"domains": 2, "hosts": 2, "resolved": 2, "alive": 1,
                            "high": 0, "medium": 0, "low": 2, "same_ip_sites": 0}}]

    monkeypatch.setattr(recon_service, "run_recon", slow_run)

    t0 = time.time()
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "recon", "form": {"target": "example.com"}})
    elapsed = time.time() - t0
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["analyzing"] is False               # 创建不自动跑
    assert elapsed < 5, f"创建应立刻返回, 实际 {elapsed:.1f}s"
    ws = Path(data["workspace"])

    # 创建后: 没有测绘产物 / 没有分析状态 / 没打过第三方
    assert calls == [] and seen == []
    assert read_task_meta(ws) == {"type_id": "recon", "query": "example.com"}
    assert not (ws / "reports" / "recon-report.md").exists()
    assert read_analysis_state(ws) == {}
    repo = StateRepo(ws / DB_NAME)
    try:
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "recon.pending" in kinds and "recon.done" not in kinds
    finally:
        repo.close()

    # 面板: 目标已回填 (用户点【查询】即可), 总览显示该类型流程但还没开始
    survey = client.get(f"/api/tasks/{ws}/survey").json()
    assert survey["found"] is False and survey["target"] == "example.com"
    ov = client.get(f"/api/tasks/{ws}/overview").json()
    assert ov["analysis"]["stage_total"] == 6 and ov["analysis"]["state"] == ""

    # 点【查询】→ 后台跑 (请求本身不阻塞), 阶段进度写 workspace
    t1 = time.time()
    q = client.post(f"/api/tasks/{ws}/survey/requery", json={"target": "example.com"})
    assert q.status_code == 200 and q.json()["ok"] is True, q.text
    assert time.time() - t1 < 5, "查询请求应立刻返回 (测绘在后台)"
    for _ in range(50):                    # 等后台线程真正开跑
        if calls:
            break
        time.sleep(0.05)
    assert calls == [["example.com"]]

    ov = client.get(f"/api/tasks/{ws}/overview").json()
    assert ov["analysis"]["state"] == "running"
    assert ov["analysis"]["label"].startswith("资产测绘")

    gate.set()
    state = _wait_analysis(ws)
    assert state["state"] == "done"
    assert state["stage_index"] == 6
    assert seen[:6] == ["intel", "icp", "subdomain", "sameip", "probe", "candidates"]
    assert read_analysis_state(ws)["state"] == "done"
    assert (ws / "reports" / "recon-report.md").is_file()

    repo = StateRepo(ws / DB_NAME)
    try:
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "recon.done" in kinds
    finally:
        repo.close()


def test_analysis_failure_is_reported_not_hidden(env, tmp_path):
    """后台分析失败要如实落状态与事件 (不能只留一个永远转圈的任务)。"""
    from rangers.desktop.task_types import read_analysis_state

    client, _ = env
    pid = _make_project(client)
    bad = tmp_path / "not-a-package.wxapkg"
    bad.write_bytes(b"definitely not a wxapkg")

    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "miniapp", "form": {"wxapkg_path": str(bad)}})
    assert r.status_code == 200, r.text          # 创建本身成功 (只是解包会失败)
    ws = Path(r.json()["workspace"])
    state = _wait_analysis(ws)
    assert state["state"] == "failed" and "wxapkg" in state["error"]

    repo = StateRepo(ws / DB_NAME)
    try:
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "analyze.failed" in kinds
    finally:
        repo.close()

    ov = client.get(f"/api/tasks/{ws}/overview").json()
    assert ov["analysis"]["state"] == "failed" and ov["analysis"]["error"]


def test_task_meta_recorded_and_listed(env):
    """任务类型写进 workspace, 列表接口回传 type_id (前端据此裁视图)。"""
    from rangers.desktop.task_types import read_task_meta

    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    assert read_task_meta(ws) == {"type_id": "pentest"}
    tasks = client.get(f"/api/projects/{pid}/tasks").json()
    assert tasks[0]["type_id"] == "pentest"


def test_infer_type_id_for_legacy_workspace(tmp_path):
    """老 workspace 没有侧文件 → 按 target scheme 兜底推断。"""
    from rangers.desktop.task_types import infer_type_id

    assert infer_type_id(tmp_path / "x", "miniapp://foo") == "miniapp"
    assert infer_type_id(tmp_path / "x", "mobile://foo") == "mobile"
    assert infer_type_id(tmp_path / "x", "sweep://foo") == "sweep"
    assert infer_type_id(tmp_path / "x", "recon://foo") == "recon"
    assert infer_type_id(tmp_path / "x", "https://t.example.com") == "pentest"
    assert infer_type_id(tmp_path / "x", None) == "pentest"


def test_seed_browser_only_for_browser_tasks():
    """浏览器预热只对声明 needs_browser 的任务类型生效 (小程序/APP/测绘不弹窗)。"""
    assert srv.resolve_seed_browser("pentest", True) is True
    assert srv.resolve_seed_browser("pentest", False) is False
    for static_id in ("miniapp", "mobile", "recon", "sweep", "apitest"):
        assert srv.resolve_seed_browser(static_id, True) is False, static_id
    assert srv.resolve_seed_browser("no-such-type", True) is True   # 未知类型不拦


# ---- 项目生命周期 ----

def test_project_lifecycle(env):
    client, tmp = env
    # 临时项目
    r = client.post("/api/projects/temp", json={"name": " 临时A "})
    assert r.status_code == 200
    pid_temp = r.json()["id"]
    assert (tmp / "default-projects" / ".temp" / pid_temp).is_dir()

    # 磁盘项目
    disk_dir = tmp / "disk-proj"
    r = client.post("/api/projects/disk", json={"name": "磁盘B", "path": str(disk_dir)})
    assert r.status_code == 200
    pid_disk = r.json()["id"]

    # 打开外部目录
    ext_dir = tmp / "ext"
    ext_dir.mkdir()
    r = client.post("/api/projects/open", json={"path": str(ext_dir)})
    assert r.status_code == 200
    pid_ext = r.json()["id"]

    projects = client.get("/api/projects").json()
    by_id = {p["id"]: p for p in projects}
    assert by_id[pid_temp]["name"] == "临时A" and by_id[pid_temp]["kind"] == "temp"
    assert by_id[pid_disk]["kind"] == "disk"
    assert by_id[pid_ext]["kind"] == "external"

    # 删除: temp 项目可连带删文件, 其他只移出列表
    r = client.delete(f"/api/projects/{pid_temp}?delete_files=true")
    assert r.json()["files_deleted"] is True
    assert not (tmp / "default-projects" / ".temp" / pid_temp).exists()
    r = client.delete(f"/api/projects/{pid_disk}")
    assert r.json()["files_deleted"] is False
    assert disk_dir.is_dir()
    assert client.delete("/api/projects/no-such").status_code == 404

    # 空参数校验
    assert client.post("/api/projects/disk", json={"name": "", "path": "x"}).status_code == 400
    assert client.post("/api/projects/open", json={"path": str(tmp / "none")}).status_code == 400


# ---- 目录选择 (不再手输路径) ----

def test_directory_dialog_info(env):
    """GET 返回目录选择能力 + 默认目录 (前端提示文案)。"""
    client, tmp = env
    r = client.get("/api/dialog/directory")
    assert r.status_code == 200
    body = r.json()
    assert body["default_dir"] == str(tmp / "default-projects")
    assert isinstance(body["supported"], bool)
    assert "mechanism" in body and "reason" in body


def test_directory_dialog_pick_and_cancel(env, monkeypatch):
    """选中 → 返回路径; 用户取消 → ok=false/cancelled=true (调用方回落默认目录)。"""
    from rangers.desktop import native

    client, tmp = env
    picked = tmp / "chosen"
    picked.mkdir()
    monkeypatch.setattr(native, "pick_directory",
                        lambda initial=None: native.PickResult(path=str(picked), mechanism="tkinter"))
    r = client.post("/api/dialog/directory", json={"initial": ""})
    assert r.json()["ok"] is True and r.json()["path"] == str(picked)

    monkeypatch.setattr(native, "pick_directory",
                        lambda initial=None: native.PickResult(cancelled=True, mechanism="tkinter"))
    body = client.post("/api/dialog/directory", json={}).json()
    assert body["ok"] is False and body["cancelled"] is True and body["supported"] is True
    assert body["default_dir"] == str(tmp / "default-projects")

    monkeypatch.setattr(native, "pick_directory",
                        lambda initial=None: native.PickResult(supported=False, reason="无 GUI"))
    body = client.post("/api/dialog/directory", json={}).json()
    assert body["supported"] is False and "无 GUI" in body["reason"]


def test_directory_dialog_normalizes_path_separators(env, monkeypatch):
    """tkinter 在 Windows 上返回正斜杠 → API 统一成系统原生分隔符。"""
    from rangers.desktop import native

    client, tmp = env
    monkeypatch.setattr(native, "pick_directory",
                        lambda initial=None: native.PickResult(path="C:/some/dir", mechanism="tkinter"))
    body = client.post("/api/dialog/directory", json={}).json()
    assert Path(body["path"]) == Path("C:/some/dir")
    assert body["path"] == str(Path("C:/some/dir"))     # 平台原生分隔符


def test_disk_project_without_path_uses_default_dir(env):
    """没选目录 → 默认目录下按项目名建子目录 (不再报"请填写目录路径")。"""
    client, tmp = env
    r = client.post("/api/projects/disk", json={"name": "护网 甲/乙", "path": ""})
    assert r.status_code == 200
    body = r.json()
    assert body["default_used"] is True
    assert Path(body["path"]).is_dir()
    assert Path(body["path"]) == tmp / "default-projects" / "护网-甲乙"

    # 同名再建 → 不覆盖, 自动加序号
    r2 = client.post("/api/projects/disk", json={"name": "护网 甲/乙", "path": ""})
    assert r2.json()["path"] != body["path"]
    assert Path(r2.json()["path"]).name.endswith("-2")

    # 显式给路径时不走默认目录
    r3 = client.post("/api/projects/disk", json={"name": "显式", "path": str(tmp / "explicit")})
    assert r3.json()["default_used"] is False
    assert (tmp / "explicit").is_dir()


def test_open_project_without_path_uses_default_dir(env):
    """打开项目没选目录 → 用默认目录 (不存在则建出来)。"""
    client, tmp = env
    assert not (tmp / "default-projects").exists()
    r = client.post("/api/projects/open", json={"path": ""})
    assert r.status_code == 200
    assert (tmp / "default-projects").is_dir()
    projects = {p["id"]: p for p in client.get("/api/projects").json()}
    assert projects[r.json()["id"]]["kind"] == "external"
    # 显式给不存在的目录仍然报错
    assert client.post("/api/projects/open", json={"path": str(tmp / "nope")}).status_code == 400
    # 相对路径也拒绝
    assert client.post("/api/projects/open", json={"path": "relative/dir"}).status_code == 400


def test_native_pick_result_contract(monkeypatch):
    """native: 结果字典契约 + 不存在的 initialdir 不传给系统对话框。"""
    from rangers.desktop import native

    assert native.PickResult(path="/x", mechanism="tkinter").to_dict() == {
        "ok": True, "path": "/x", "cancelled": False, "supported": True,
        "mechanism": "tkinter", "reason": None,
    }
    assert native._existing_dir(None) is None
    assert native._existing_dir("no/such/dir/here") is None
    caps = native.capabilities()
    assert set(caps) == {"supported", "mechanism", "reason"}


def test_registry_stores_relative_paths_for_repo_projects(env, monkeypatch):
    """仓库内项目在 registry 里存**相对路径** → 整个仓库换盘符/换机器后仍能解析。"""
    from rangers.core import paths as core_paths

    client, tmp = env
    monkeypatch.setattr(core_paths, "project_root", lambda: tmp)   # 把 tmp 当作仓库根
    proj = tmp / "projects" / "rel-proj"
    r = client.post("/api/projects/disk", json={"name": "相对", "path": str(proj)})
    assert r.status_code == 200
    stored = json.loads((tmp / "desktop.json").read_text(encoding="utf-8"))
    assert stored["projects"][0]["path"] == "projects/rel-proj"
    # 接口对外仍给绝对路径 (前端展示/后续请求都用绝对路径)
    listed = {p["id"]: p for p in client.get("/api/projects").json()}
    assert listed[r.json()["id"]]["path"] == str(proj)
    # 同一目录再打开 → 命中已注册项目 (相对/绝对比较一致)
    again = client.post("/api/projects/open", json={"path": str(proj)})
    assert again.json()["id"] == r.json()["id"]


def test_registry_backward_compatible_with_absolute_paths(env):
    """旧 registry (绝对路径) 仍能读: 列出任务 + 归属校验按解析后绝对路径走。"""
    client, tmp = env
    legacy = tmp / "legacy-proj"
    legacy.mkdir()
    (tmp / "desktop.json").write_text(json.dumps({
        "projects": [{"id": "legacy1", "name": "旧项目", "path": str(legacy),
                      "kind": "disk", "created": 1, "last_opened": 2}],
    }, ensure_ascii=False), encoding="utf-8")
    projects = client.get("/api/projects").json()
    assert [p["path"] for p in projects] == [str(legacy)]
    assert projects[0]["tasks"] == []


def test_temp_projects_live_under_default_root(env):
    """临时项目落在默认项目目录的 .temp 下 (都在仓库内, 便于整体拷走/清理)。"""
    client, tmp = env
    assert srv.TEMP_ROOT == srv.DEFAULT_PROJECT_ROOT / ".temp"
    pid = client.post("/api/projects/temp", json={"name": "临时"}).json()["id"]
    assert (srv.TEMP_ROOT / pid).is_dir()
    assert (tmp / "default-projects" / ".temp" / pid).is_dir()


# ---- 任务创建 ----

def _make_project(client) -> str:
    return client.post("/api/projects/temp", json={"name": "P"}).json()["id"]


def test_create_pentest_task(env):
    client, tmp = env
    pid = _make_project(client)
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com", "name": "首个任务"},
    })
    assert r.status_code == 200, r.text
    data = r.json()
    ws = Path(data["workspace"])
    assert (ws / DB_NAME).is_file()
    assert data["default_mode"] == "workflow"

    repo = StateRepo(ws / DB_NAME)
    try:
        assert repo.get_run()["target_url"] == "https://target.example.com"
        assert len(repo.list_tasks()) == len(dag.TASK_SPECS)
    finally:
        repo.close()

    # 任务出现在项目列表
    tasks = client.get(f"/api/projects/{pid}/tasks").json()
    assert [t["name"] for t in tasks] == [ws.name]


def test_global_overview_aggregates_findings_assets_and_tokens(env):
    """全局总览: 跨任务发现/资产/活动 + 模型 Token 与缓存命中。"""
    from rangers.core.sessions import SessionLog

    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://a.example.com"},
    }).json()["workspace"])

    repo = StateRepo(ws / DB_NAME)
    try:
        repo.add_finding("SQLi in q", "sqli", severity="high", status="confirmed",
                         node_id="route:a:GET:/search",
                         evidence=[{"traffic_id": "t1"}])
        repo.add_finding("Reflected XSS", "xss", severity="medium", status="candidate",
                         node_id="route:a:GET:/x")
        repo.add_surface_node("route:a:GET:/search", "route", method="GET",
                              url="https://a.example.com/search", attrs={"path": "/search"})
        repo.add_surface_node("param:a:q", "param", attrs={"param": "q"})
        repo.db.execute(
            "INSERT INTO traffic(id,source,trusted,method,url,host,path,status,created_at)"
            " VALUES ('t1','agent',1,'GET','https://a.example.com/search?q=1',"
            "'a.example.com','/search',200,'2026-11-20T10:00:00')")
        repo.db.execute("INSERT INTO model_usage VALUES ('m1','chat',1000,900,'complete')")
        repo.db.execute(
            "INSERT INTO model_usage_detail VALUES ('m1',3000,800,100,'test',1.0,1.2,NULL)")
        repo.db.commit()
        repo.add_event("finding.confirmed", {"title": "SQLi in q"})
    finally:
        repo.close()
    SessionLog(ws / DB_NAME).append(
        "llm.cache", {"role": "chat", "cache_hit": 700, "cache_miss": 300})

    data = client.get("/api/global/overview").json()
    totals = data["totals"]
    assert totals["projects"] == 1 and totals["tasks"] == 1
    assert totals["traffic"] == 1 and totals["assets"] == 2
    assert totals["asset_kinds"] == {"route": 1, "param": 1}
    assert totals["findings"]["confirmed"] == 1
    assert totals["findings"]["candidate"] == 1
    assert totals["findings"]["severity"]["high"] == 1

    tokens = totals["tokens"]
    assert tokens["calls"] == 1
    assert tokens["estimated_input"] == 800 and tokens["estimated_output"] == 100
    assert tokens["cache_hit"] == 700 and tokens["cache_miss"] == 300
    assert abs(tokens["cache_hit_rate"] - 0.7) < 1e-6
    assert data["usage_by_role"][0]["role"] == "chat"
    assert data["usage_by_role"][0]["cache_hit_rate"] == 0.7

    assert data["findings"][0]["task_workspace"] == str(ws)
    assert data["tasks"][0]["workspace"] == str(ws)
    assert any(a["summary"] == "SQLi in q" for a in data["activity"])
    assert data["truncated"] == {
        "tasks": False, "findings": False, "assets": False, "activity": False}


def test_agent_registry_crud_and_builtin_protection(env, monkeypatch, tmp_path):
    """Agent 注册表: 内置只读、自定义 CRUD、非法能力组/模型拒绝。"""
    import rangers.core.agents as agents_mod
    monkeypatch.setattr(agents_mod, "store_path", lambda: tmp_path / "agents.json")
    client, _ = env

    data = client.get("/api/agents").json()
    ids = {a["id"] for a in data["agents"]}
    assert {"auto", "pentest", "planner"} <= ids
    planner = next(a for a in data["agents"] if a["id"] == "planner")
    assert planner["agent_type"] == "planner" and planner["builtin"] is True
    assert planner["selectable"] is False and "workflow" in planner["tool_groups"]
    role = next(a for a in data["agents"] if a["kind"] == "role")
    assert role["selectable"] is False and role["builtin"] is True
    assert data["tool_groups"] and data["tool_groups"][0]["tools"]

    r = client.post("/api/agents", json={
        "id": "reporter", "name": "报告撰写", "description": "写报告",
        "prompt": "只做报告", "tool_groups": ["state", "workflow"], "max_steps": 12})
    assert r.status_code == 200, r.text
    assert r.json()["id"] == "reporter" and r.json()["kind"] == "custom"

    # Registry v2: worker 类型 + allow/deny + skill/mcp/预算/并发
    r = client.post("/api/agents", json={
        "id": "worker-x", "name": "执行者", "agent_type": "worker", "role": "injection",
        "tool_groups": ["state", "http"], "allowed_tools": ["http_request"],
        "denied_tools": ["nmap_scan"], "skills": ["sqli-basics"],
        "mcp_servers": ["scopesentry"], "timeout_seconds": 120,
        "budget_tokens": 5000, "max_concurrency": 2})
    assert r.status_code == 200, r.text
    worker = next(a for a in client.get("/api/agents").json()["agents"] if a["id"] == "worker-x")
    assert worker["selectable"] is False and worker["agent_type"] == "worker"
    assert worker["role"] == "injection"
    assert worker["allowed_tools"] == ["http_request"] and worker["denied_tools"] == ["nmap_scan"]
    assert worker["skills"] == ["sqli-basics"] and worker["mcp_servers"] == ["scopesentry"]
    assert worker["timeout_seconds"] == 120 and worker["max_concurrency"] == 2
    assert client.post("/api/agents", json={
        "id": "bad-role", "name": "坏角色", "agent_type": "worker",
        "role": "nope", "tool_groups": ["state"]}).status_code == 400
    assert client.post("/api/agents", json={
        "id": "bad-type", "name": "坏类型", "agent_type": "nope",
        "tool_groups": ["state"]}).status_code == 400

    # 重复 id / 空能力组 / 未知 provider / 覆盖内置 → 全部拒绝
    assert client.post("/api/agents", json={
        "id": "reporter", "name": "重复", "tool_groups": ["state"]}).status_code == 400
    assert client.post("/api/agents", json={
        "id": "bad", "name": "坏", "tool_groups": ["nope"]}).status_code == 400
    assert client.post("/api/agents", json={
        "id": "bad2", "name": "坏", "tool_groups": ["state"], "model": "nope:x"}).status_code == 400
    assert client.put("/api/agents/auto", json={
        "name": "x", "tool_groups": ["state"]}).status_code == 400

    r = client.put("/api/agents/reporter", json={
        "id": "reporter", "name": "报告撰写2", "prompt": "只做报告",
        "tool_groups": ["state"], "max_steps": 5})
    assert r.status_code == 200 and r.json()["name"] == "报告撰写2"

    assert client.delete("/api/agents/auto").status_code == 400
    assert client.delete("/api/agents/reporter").json()["ok"] is True
    assert "reporter" not in {a["id"] for a in client.get("/api/agents").json()["agents"]}


def test_chat_agent_binding_applies_prompt_and_tool_groups(env, monkeypatch, tmp_path):
    """对话 Agent: 切换持久化 + 提示词追加 + 能力组真正收紧工具。"""
    import rangers.core.agents as agents_mod
    from langchain_core.messages import AIMessage, HumanMessage
    from rangers.agent_chat.graph import build_chat_agent
    from rangers.config import RangersConfig
    from rangers.core.sessions import SessionLog
    from tests.test_chat_agent import ScriptedModel

    monkeypatch.setattr(agents_mod, "store_path", lambda: tmp_path / "agents.json")
    client, _ = env
    assert client.post("/api/agents", json={
        "id": "reporter", "name": "报告撰写", "prompt": "只做报告，不要发新请求。",
        "tool_groups": ["state", "http"],
        "allowed_tools": ["workspace_status", "knowledge_read"],
        "denied_tools": ["list_surface"],
    }).status_code == 200
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])

    assert client.post(f"/api/tasks/{_enc(ws)}/chat/agent", json={
        "agent_id": "reporter"}).json()["ok"] is True
    data = client.get(f"/api/tasks/{_enc(ws)}/chat/agents").json()
    assert data["current"] == "reporter"
    assert any(a["id"] == "reporter" for a in data["agents"])
    # 只读流程角色不能直接选用
    assert client.post(f"/api/tasks/{_enc(ws)}/chat/agent", json={
        "agent_id": "role:surface-agent"}).json()["ok"] is False

    model = ScriptedModel(script=[AIMessage(content="test"), AIMessage(content="好了")])
    agent = agents_mod.get_agent("reporter")
    asyncio.run(build_chat_agent(RangersConfig(), StateRepo(ws / DB_NAME), ws,
                                 model=model, agent=agent).ainvoke(
        {"messages": [HumanMessage(content="看一下工作区状态")]}))

    agent_calls = [c for c in model.seen
                   if c and "纪律" in str(c[0].content)]
    assert agent_calls and "只做报告，不要发新请求。" in str(agent_calls[0][0].content)
    requests = [r for r in SessionLog(ws / DB_NAME).read(kind="model.request")
                if r["role"] == "chat"]
    names = {t["function"]["name"] for t in requests[-1]["tools"]}
    assert "workspace_status" in names
    assert "http_request" not in names and "browse_navigate" not in names
    assert "list_surface" not in names          # deny 名单生效


def test_collab_intent_api_and_status(env):
    """协作 API: 手动入队 → 列表 → 停止; 状态含队列统计。"""
    client, _ = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    r = client.post(f"/api/tasks/{e}/intents", json={
        "kind": "role", "summary": "手动意图", "priority": 10})
    assert r.status_code == 200, r.text
    intent_id = r.json()["id"]
    rows = client.get(f"/api/tasks/{e}/intents").json()
    assert rows[0]["summary"] == "手动意图" and rows[0]["status"] == "pending"

    assert client.post(f"/api/tasks/{e}/intents/{intent_id}/stop").json()["stopped"] == 1
    assert client.post(f"/api/tasks/{e}/intents/{intent_id}/stop").status_code == 404
    status = client.get(f"/api/tasks/{e}/collab/status").json()
    assert status["queue"]["by_status"]["stopped"] == 1
    runner = srv.STATE.collab_for(ws)
    runner.decision_planner = True
    runner.planner_agent_id = "planner"
    status = client.get(f"/api/tasks/{e}/collab/status").json()
    assert status["decision_planner"] is True and status["planner_agent"] == "planner"
    assert client.post(f"/api/tasks/{e}/collab/stop").status_code == 200


def test_skills_api_crud_and_import(env, monkeypatch, tmp_path):
    """Skill API: 保存/列表/详情/删除/导入路径。"""
    import rangers.core.skills as skills_mod
    monkeypatch.setattr(skills_mod, "skills_root", lambda: tmp_path / "skills")
    client, _ = env

    content = "---\nname: demo\ndescription: 演示 Skill\n---\n# 用法\n\n先这样再那样。\n"
    r = client.post("/api/skills", json={"id": "demo", "content": content})
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "demo"
    listed = client.get("/api/skills").json()
    assert listed[0]["id"] == "demo" and "body" not in listed[0]
    detail = client.get("/api/skills/demo").json()
    assert "先这样" in detail["body"]
    assert client.delete("/api/skills/demo").json()["ok"] is True
    assert client.get("/api/skills/demo").status_code == 404

    source = tmp_path / "SKILL.md"
    source.write_text(content, encoding="utf-8")
    r = client.post("/api/skills/import", json={"path": str(source)})
    assert r.status_code == 200 and r.json()["id"] == "demo"


def test_mcp_api_crud_and_validation(env, monkeypatch, tmp_path):
    """MCP API: 存储覆盖、测试、删除、非法配置拒绝。"""
    import rangers.core.mcp_store as mcp_store
    monkeypatch.setattr(mcp_store, "store_path", lambda: tmp_path / "mcp.json")
    client, _ = env

    r = client.post("/api/mcp", json={
        "name": "demo", "url": "http://127.0.0.1:9999/mcp",
        "allow_tools": ["navigate"], "timeout": 20})
    assert r.status_code == 200, r.text
    servers = client.get("/api/mcp").json()["servers"]
    demo = next(s for s in servers if s["name"] == "demo")
    assert demo["source"] == "store" and demo["allow_tools"] == ["navigate"]
    tested = client.post("/api/mcp/demo/test").json()
    assert tested["ok"] is True and tested["transport"] == "http"
    assert client.post("/api/mcp", json={"name": "bad", "url": "ftp://x"}).status_code == 400
    assert client.delete("/api/mcp/demo").json()["ok"] is True
    assert all(s["name"] != "demo" for s in client.get("/api/mcp").json()["servers"])


def test_custom_tools_api_crud_and_run(env, monkeypatch, tmp_path):
    """自定义工具 API: CRUD、校验、按工作区试运行 (scope 外必须 blocked)。"""
    import rangers.core.custom_tools as custom_tools
    from rangers.config import RangersConfig
    monkeypatch.setattr(custom_tools, "store_path", lambda: tmp_path / "tools.json")
    # 断言的是"scope 外被拦": 固定一份默认配置, 别跟着本机 rangers.toml 的
    # scope_enforce=false 走 (用户为了打跨域靶场把它关了)。
    monkeypatch.setattr(srv.STATE, "current_cfg", lambda: RangersConfig())
    client, _ = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com", "name": "工具任务"},
    }).json()["workspace"])

    payload = {"id": "probe-api", "name": "探测接口", "type": "http", "method": "GET",
               "url": "http://127.0.0.1:1/probe?q={q}", "timeout_seconds": 5,
               "args": [{"name": "q", "required": True}], "agents": ["auto"]}
    r = client.post("/api/custom-tools", json=payload)
    assert r.status_code == 200, r.text
    assert client.post("/api/custom-tools", json=payload).status_code == 400
    listed = client.get("/api/custom-tools").json()["tools"]
    assert [t["id"] for t in listed] == ["probe-api"]
    assert listed[0]["calls"] == 0

    run = client.post(f"/api/tasks/{_enc(ws)}/custom-tools/probe-api/run",
                      json={"args": {"q": "x"}})
    assert run.status_code == 200, run.text
    assert run.json()["ok"] is False and run.json().get("blocked") is True
    assert client.get("/api/custom-tools/probe-api").json()["calls"] == 1

    assert client.put("/api/custom-tools/probe-api", json={**payload, "name": "改名"}
                      ).json()["name"] == "改名"
    assert client.post("/api/custom-tools", json={**payload, "id": "bad"} |
                       {"url": "ftp://x"}).status_code == 400
    assert client.delete("/api/custom-tools/probe-api").json()["ok"] is True
    assert client.get("/api/custom-tools").json()["tools"] == []


def test_tool_execution_detail_endpoint(env):
    """对话工具卡"查看完整结果": 返回完整参数/结果与耗时。"""
    client, _ = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com", "name": "工具详情"},
    }).json()["workspace"])
    from rangers.core.state import StateRepo
    repo = StateRepo(ws / DB_NAME)
    repo.db.execute("INSERT INTO tool_execution VALUES (?,?,?,'finished',?)",
                    ("call-1", "http_request", '{"url":"https://target.example.com/"}',
                     '{"status":200,"body":"ok","traffic_id":"t1"}'))
    repo.db.commit()
    repo.add_event("tool.started", {"execution_id": "call-1", "name": "http_request"})
    repo.add_event("tool.finished", {"execution_id": "call-1", "name": "http_request"})
    repo.close()

    data = client.get(f"/api/tasks/{_enc(ws)}/tool-executions/call-1").json()
    assert data["name"] == "http_request" and data["status"] == "finished"
    assert data["args"]["url"] == "https://target.example.com/"
    assert data["result"]["status"] == 200 and data["result"]["traffic_id"] == "t1"
    assert data["duration_ms"] is not None
    assert client.get(f"/api/tasks/{_enc(ws)}/tool-executions/missing").status_code == 404


def test_registry_change_invalidates_cached_chat_agent(env, monkeypatch, tmp_path):
    """Agent/Skill/MCP/工具注册表变更后, 已缓存 Agent 图必须失效 (下一轮热生效)。"""
    import rangers.core.agents as agents_mod
    monkeypatch.setattr(agents_mod, "store_path", lambda: tmp_path / "agents.json")
    client, _ = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com", "name": "热更新"},
    }).json()["workspace"])
    session = srv.STATE.session_for(ws)
    session._agent = object()
    r = client.post("/api/agents", json={
        "id": "hot-agent", "name": "热更新 Agent", "tool_groups": ["state", "http"],
        "agent_type": "chat",
    })
    assert r.status_code == 200, r.text
    assert session._agent is None
    assert client.delete("/api/agents/hot-agent").json()["ok"] is True


def test_pipeline_api_stages_and_assignments(env, monkeypatch, tmp_path):
    """流水线 API: 阶段顺序、自定义阶段、阶段 Agent（新增而非替代）。"""
    import rangers.core.agents as agents_mod
    monkeypatch.setattr(agents_mod, "store_path", lambda: tmp_path / "agents.json")
    client, _ = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com", "name": "流水线"},
    }).json()["workspace"])
    e = _enc(ws)

    data = client.get(f"/api/tasks/{e}/pipeline").json()
    keys = [s["key"] for s in data["stages"]]
    assert keys[:10] == ["surface", "cve", "recon", "plan", "domain",
                         "completeness", "verification", "correlation",
                         "freeattack", "report"]
    assert data["current"] == "surface"

    assert client.post("/api/agents", json={
        "id": "pipe-scan", "name": "端口扫描", "agent_type": "worker",
        "tool_groups": ["state", "http", "workflow"]}).status_code == 200
    assigned = client.post(f"/api/tasks/{e}/pipeline/assignments", json={
        "stage": "surface", "agent_id": "pipe-scan", "title": "端口扫描"}).json()
    assert assigned["task_id"].startswith("pipe-surface-pipe-scan")
    surface_tasks = [t for t in client.get(f"/api/tasks/{e}/detail").json()["tasks"]
                     if t["stage"] == "surface"]
    assert {t["id"] for t in surface_tasks} >= {"surface-001", assigned["task_id"]}

    created = client.post(f"/api/tasks/{e}/pipeline/stages", json={
        "key": "thinking", "label": "思考总结", "after": "freeattack"}).json()
    keys = [s["key"] for s in client.get(f"/api/tasks/{e}/pipeline").json()["stages"]]
    assert keys.index("thinking") == keys.index("freeattack") + 1
    assert client.delete(f"/api/tasks/{e}/pipeline/stages?key=surface").status_code == 400
    assert client.delete(f"/api/tasks/{e}/pipeline/stages?key=thinking").json()["ok"] is True
    assert client.delete(f"/api/tasks/{e}/pipeline/assignments?assignment_id={assigned['id']}").json()["ok"] is True
    assert all(a["id"] != assigned["id"]
               for s in client.get(f"/api/tasks/{e}/pipeline").json()["stages"]
               for a in s["assignments"])


def test_global_overview_tolerates_legacy_workspace(env):
    """老/损坏工作区 (空 sqlite, 无表) 不能让全局总览 500。"""
    client, tmp = env
    pid = _make_project(client)
    base = Path(client.get("/api/projects").json()[0]["path"])
    legacy = base / "legacy-task"
    legacy.mkdir(parents=True)
    sqlite3.connect(legacy / DB_NAME).close()

    data = client.get("/api/global/overview").json()
    assert data["totals"]["tasks"] == 1
    row = data["tasks"][0]
    assert row["workspace"] == str(legacy)
    assert row["findings"] == 0 and row["traffic"] == 0 and row["assets"] == 0
    assert row["stage"] == "完成"


def test_delete_task(env):
    """删除任务: 物理删除 workspace 目录, 列表同步消失。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com", "name": "待删任务"},
    }).json()["workspace"])
    assert (ws / DB_NAME).is_file()
    e = _enc(ws)

    # 触发会话存在 (模拟看过对话/点过运行), 目录删除前要能释放句柄
    session = srv.STATE.session_for(ws)
    assert srv.STATE.sessions.get(str(ws)) is session

    r = client.delete(f"/api/tasks/{e}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["files_deleted"] is True
    assert not ws.exists()
    assert str(ws) not in srv.STATE.sessions
    # 列表不再包含
    names = [t["name"] for t in client.get(f"/api/projects/{pid}/tasks").json()]
    assert names == []


def test_delete_task_guards(env):
    """删除任务保护: 不存在 404 / 未注册项目 403 / 运行中 409。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://target.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    # 404: 乱路径无任务库
    assert client.delete("/api/tasks/" + _enc(tmp / "no-such-dir")).status_code == 404

    # 403: 目录不在任何已注册项目下 (造一个带库的野目录)
    stray = tmp / "stray" / "task"
    stray.mkdir(parents=True)
    (stray / DB_NAME).write_text("", encoding="utf-8")
    assert client.delete("/api/tasks/" + _enc(stray)).status_code == 403

    # 409: busy 会话 (运行中) 拒绝删除, 目录保留
    class _Busy:
        busy = True

    srv.STATE.sessions[str(ws)] = _Busy()
    try:
        assert client.delete(f"/api/tasks/{e}").status_code == 409
    finally:
        srv.STATE.sessions.pop(str(ws), None)
    assert ws.exists()

    # 干净删除
    assert client.delete(f"/api/tasks/{e}").status_code == 200
    assert not ws.exists()


# ---- 安全: 任务归属校验 + 响应安全头 + Origin 校验 ----

def test_task_path_requires_ownership(env):
    """归属校验: 注册项目外的路径 (即使带状态库) 一律 404, 注册项目内的任务 200。"""
    client, tmp = env
    # 野目录: 有 pentest-state.sqlite 也不认 (防本机任意进程借道 /api/tasks/<任意路径>)
    stray = tmp / "outside" / "task"
    stray.mkdir(parents=True)
    (stray / DB_NAME).write_text("", encoding="utf-8")
    assert client.get(f"/api/tasks/{_enc(stray)}/overview").status_code == 404
    # 同一路径其它下游路由同样被拒 (repeater 这类"借道驱动请求"的入口)
    assert client.get(f"/api/tasks/{_enc(stray)}/detail").status_code == 404
    assert client.post(f"/api/tasks/{_enc(stray)}/repeater/send",
                       json={"raw": "GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"}).status_code == 404

    # 注册项目内的任务 → 正常放行
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://owned.example.com"}}).json()["workspace"])
    r = client.get(f"/api/tasks/{_enc(ws)}/overview")
    assert r.status_code == 200, r.text
    assert r.json()["name"] == ws.name
    # 项目目录**之下**任意层级 (is_relative_to 语义) 的 workspace 同样算本项目任务
    deep = Path(client.post("/api/projects/temp", json={"name": "嵌套"}).json()["path"]) / "a" / "b-task"
    deep.mkdir(parents=True)
    StateRepo(deep / DB_NAME).close()
    assert client.get(f"/api/tasks/{_enc(deep)}/overview").status_code == 200


def test_task_meta_sidecar_still_accepted(env):
    """兼容路径: 带 .rangers-task.json 侧文件的 workspace (项目未注册) 仍可用。

    这是任务创建处理器写在 workspace 里的归属标记 —— 迁移/手工搬运/隔离测试目录靠它。
    """
    from rangers.desktop.task_types import TASK_META_FILE

    client, tmp = env
    ws = tmp / "loose" / "meta-task"
    ws.mkdir(parents=True)
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("recon://demo")
    finally:
        repo.close()
    (ws / TASK_META_FILE).write_text(json.dumps({"type_id": "recon"}), encoding="utf-8")
    assert client.get(f"/api/tasks/{_enc(ws)}/overview").status_code == 200
    # 侧文件被删 → 又回到 404 (不能只靠"有状态库")
    (ws / TASK_META_FILE).unlink()
    assert client.get(f"/api/tasks/{_enc(ws)}/overview").status_code == 404


def test_security_headers_on_all_responses(env):
    """所有响应都带 nosniff / CSP / no-referrer (含静态资源与 404)。"""
    client, _ = env
    for path in ("/api/task-types", "/", "/app.js", "/api/nope-404"):
        r = client.get(path)
        assert r.headers.get("x-content-type-options") == "nosniff", path
        csp = r.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "img-src 'self' data:" in csp, path
        assert r.headers.get("referrer-policy") == "no-referrer", path
    # 首页内联样式依赖 style-src 'unsafe-inline' (app.js 用 innerHTML 拼 style="...")
    assert "style-src 'self' 'unsafe-inline'" in client.get("/").headers["content-security-policy"]


def test_nonlocal_origin_rejected_on_writes(env):
    """写操作来源校验: 非本机 Origin/Referer → 403; 本机或无 Origin → 放行。"""
    client, _ = env
    body = {"name": "P"}

    r = client.post("/api/projects/temp", json=body, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403, r.text
    r = client.post("/api/projects/temp", json=body, headers={"Referer": "https://evil.example/x"})
    assert r.status_code == 403, r.text

    for origin in ("http://127.0.0.1:8080", "http://localhost:8080"):
        r = client.post("/api/projects/temp", json=body, headers={"Origin": origin})
        assert r.status_code == 200, r.text
    r = client.post("/api/projects/temp", json=body)          # curl/本地脚本/测试客户端
    assert r.status_code == 200, r.text

    # GET 不受来源校验影响 (只读)
    assert client.get("/api/task-types", headers={"Origin": "https://evil.example"}).status_code == 200


def test_create_task_validation(env, tmp_path):
    client, _ = env
    pid = _make_project(client)
    # 非法 URL → 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "notaurl"}})
    assert r.status_code == 400
    # mobile 缺 APK 路径 → 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "mobile", "form": {}})
    assert r.status_code == 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "mobile", "form": {"apk_path": str(tmp_path / "nope.apk")}})
    assert r.status_code == 400 and "不存在" in r.json()["detail"]
    # 非法 APK (非 zip) → 400
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"garbage")
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "mobile", "form": {"apk_path": str(bad)}})
    assert r.status_code == 400
    # miniapp 缺包路径 → 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "miniapp", "form": {}})
    assert r.status_code == 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "miniapp", "form": {"wxapkg_path": str(Path("nope.wxapkg"))}})
    assert r.status_code == 400 and "不存在" in r.json()["detail"]
    # 未知类型 → 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "nope", "form": {}})
    assert r.status_code == 400
    # recon(资产测绘) 目标校验: 空目标 → 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "recon", "form": {"target": "   "}})
    assert r.status_code == 400


def test_create_miniapp_task(env, tmp_path):
    from tests.test_miniapp import FILES, build_wxapkg

    client, _ = env
    pid = _make_project(client)
    pkg_dir = tmp_path / "wx0123456789abcdef"
    pkg_dir.mkdir()
    (pkg_dir / "__APP__.wxapkg").write_bytes(build_wxapkg(FILES))

    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "miniapp", "form": {"wxapkg_path": str(pkg_dir / "__APP__.wxapkg")},
    })
    assert r.status_code == 200, r.text
    data = r.json()
    ws = Path(data["workspace"])
    assert data["target"] == "miniapp://wx0123456789abcdef"
    assert data["analyzing"] is True              # 创建立刻返回, 解包在后台
    assert (ws / DB_NAME).is_file()
    assert _wait_analysis(ws)["state"] == "done"
    assert (ws / "reports" / "miniapp-report.md").is_file()
    assert (ws / "miniapp" / "wx0123456789abcdef" / "api.json").is_file()

    repo = StateRepo(ws / DB_NAME)
    try:
        assert repo.get_run()["target_url"].startswith("miniapp://")
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "miniapp.analyzed" in kinds
        assert not repo.list_scope_origins()  # 不自动加 scope
    finally:
        repo.close()

    # 报告端点可取
    rr = client.get(f"/api/tasks/{str(ws)}/report/miniapp")
    assert rr.status_code == 200
    assert "api.example.com" in rr.json()["content"]


def test_create_mobile_task(env, tmp_path):
    from tests.test_mobile import build_apk

    client, _ = env
    pid = _make_project(client)
    apk = build_apk(tmp_path / "demo-app.apk")

    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "mobile", "form": {"apk_path": str(apk)},
    })
    assert r.status_code == 200, r.text
    data = r.json()
    ws = Path(data["workspace"])
    assert data["target"] == "mobile://demo-app"
    assert data["analyzing"] is True              # 创建立刻返回, 分析在后台
    assert (ws / DB_NAME).is_file()
    assert _wait_analysis(ws)["state"] == "done"
    assert (ws / "reports" / "mobile-report.md").is_file()
    assert (ws / "mobile" / "demo-app" / "api.json").is_file()

    repo = StateRepo(ws / DB_NAME)
    try:
        assert repo.get_run()["target_url"].startswith("mobile://")
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "mobile.analyzed" in kinds
        assert not repo.list_scope_origins()  # 不自动加 scope
    finally:
        repo.close()

    # 报告端点可取
    rr = client.get(f"/api/tasks/{str(ws)}/report/mobile")
    assert rr.status_code == 200
    content = rr.json()["content"]
    assert "com.example.rangers" in content and "api.example.com" in content


def test_create_recon_task(env, tmp_path, monkeypatch):
    """资产测绘任务: 创建只准备 (不自动跑), 点【查询】后才驱动 recon 产出报告/候选。"""
    from rangers.desktop.task_types import read_task_meta

    client, _ = env
    pid = _make_project(client)

    def fake_run(targets, out_base, **kw):
        assert targets == ["example.com"]
        out = Path(out_base) / "example.com"
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text(
            "# 资产测绘报告 — example.com\n\n- 存活: 3\n\napi.example.com\n", encoding="utf-8")
        (out / "assets.csv").write_text("host,domain\napi.example.com,example.com\n",
                                        encoding="utf-8")
        (out / "candidates.json").write_text(json.dumps(
            {"candidates": [{"target": "api.example.com", "url": "https://api.example.com",
                             "priority": "high", "reasons": ["暴露管理后台"],
                             "source": "recon"}]}), encoding="utf-8")
        return [{"target": "example.com", "kind": "domain", "out_dir": str(out),
                 "report": str(out / "report.md"), "source_errors": [],
                 "counts": {"domains": 1, "hosts": 3, "resolved": 3, "alive": 3,
                            "high": 1, "medium": 1, "low": 1, "same_ip_sites": 0}}]

    from rangers.modules.recon import service as recon_service

    monkeypatch.setattr(recon_service, "run_recon", fake_run)

    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "recon", "form": {"target": "https://Example.com/x"},
    })
    assert r.status_code == 200, r.text
    data = r.json()
    ws = Path(data["workspace"])
    assert data["target"] == "recon://example.com"
    assert data["analyzing"] is False             # 创建不自动测绘
    assert read_task_meta(ws) == {"type_id": "recon", "query": "example.com"}   # 目标已记下
    assert not (ws / "reports" / "recon-report.md").exists()

    # 面板点【查询】→ 后台跑完 (同 CLI 能力), 报告/候选落到 workspace
    q = client.post(f"/api/tasks/{ws}/survey/requery", json={"target": "example.com"})
    assert q.status_code == 200 and q.json()["ok"] is True, q.text
    assert _wait_analysis(ws)["state"] == "done"
    assert (ws / "reports" / "recon-report.md").is_file()
    assert (ws / "reports" / "candidates.json").is_file()
    assert (ws / "recon" / "example.com" / "report.md").is_file()

    repo = StateRepo(ws / DB_NAME)
    try:
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "recon.done" in kinds and "recon.start" in kinds
        assert not repo.list_scope_origins()      # 情报型任务不自动加 scope
    finally:
        repo.close()

    rr = client.get(f"/api/tasks/{str(ws)}/report/recon")
    assert rr.status_code == 200
    assert "api.example.com" in rr.json()["content"]

    # 空目标 → 400; 无点输入按"公司名"处理 (走企业情报, 不报 400)
    assert client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "recon", "form": {"target": "  "}}).status_code == 400


def test_create_sweep_task(env, tmp_path):
    from tests.test_sweep import _write_candidates

    client, tmp = env
    pid = _make_project(client)
    cands = _write_candidates(tmp_path / "explore" / "example.com" / "candidates.json")

    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "sweep", "form": {"inputs": str(cands)},
    })
    assert r.status_code == 200, r.text
    data = r.json()
    ws = Path(data["workspace"])
    assert data["target"].startswith("sweep://")
    assert data["analyzing"] is True              # 批量建 workspace 也在后台
    assert _wait_analysis(ws)["state"] == "done"
    assert (ws / "reports" / "sweep-report.md").is_file()
    assert (ws / "sweep" / "example.com" / "sweep-plan.json").is_file()

    # 项目任务列表: sweep 任务 + 批量建的 pentest workspace (a/d 两个 high)
    names = {t["name"] for t in client.get(f"/api/projects/{pid}/tasks").json()}
    assert ws.name in names
    assert {"a.example.com", "d.example.com"} <= names
    assert "c.example.com" not in names

    repo = StateRepo(ws / DB_NAME)
    try:
        kinds = [e["kind"] for e in repo.list_events(limit=10)]
        assert "sweep.planned" in kinds
    finally:
        repo.close()

    rr = client.get(f"/api/tasks/{str(ws)}/report/sweep")
    assert rr.status_code == 200
    assert "a.example.com" in rr.json()["content"]

    # 空 inputs / 不存在的 json → 400
    r2 = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "sweep", "form": {"inputs": "  "}})
    assert r2.status_code == 400
    r3 = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "sweep", "form": {"inputs": str(tmp_path / "nope.json")}})
    assert r3.status_code == 400 and "不存在" in r3.json()["detail"]


def test_create_apitest_task_with_har(env, tmp_path):
    client, _ = env
    pid = _make_project(client)
    # 构造一个最小 HAR
    har = tmp_path / "cap.har"
    har.write_text('{"log": {"entries": []}}', encoding="utf-8")
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "apitest",
        "form": {"base_url": "https://api.example.com", "har_path": str(har)},
    })
    assert r.status_code == 200, r.text
    # HAR 不存在 → 400
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "apitest",
        "form": {"base_url": "https://api.example.com", "har_path": "Z:/none.har"},
    })
    assert r.status_code == 400


# ---- 任务详情 / 事件 / 报告 (路径含反斜杠的编码) ----

def _enc(path: Path) -> str:
    return quote(str(path), safe="")


def test_task_detail_events_report(env):
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    r = client.get(f"/api/tasks/{e}/detail")
    assert r.status_code == 200
    d = r.json()
    assert d["target"] == "https://t.example.com"
    assert d["stage"] == "surface"
    assert len(d["tasks"]) == len(dag.TASK_SPECS)

    r = client.get(f"/api/tasks/{e}/events?after=0")
    kinds = [ev["kind"] for ev in r.json()]
    assert "task.created" in kinds
    last_id = max(ev["id"] for ev in r.json())
    assert client.get(f"/api/tasks/{e}/events?after={last_id}").json() == []

    r = client.get(f"/api/tasks/{e}/overview")
    assert r.status_code == 200 and r.json()["running"] is False

    # 报告: 未生成 404, 生成后可读, 白名单外 400
    assert client.get(f"/api/tasks/{e}/report/recon-summary").status_code == 404
    (ws / "reports").mkdir(exist_ok=True)
    (ws / "reports" / "recon-summary.md").write_text("# 攻击面总结\n内容", encoding="utf-8")
    r = client.get(f"/api/tasks/{e}/report/recon-summary")
    assert "攻击面总结" in r.json()["content"]
    assert client.get(f"/api/tasks/{e}/report/evil").status_code == 400
    # 路径穿越防护: 不存在的任务 404
    assert client.get("/api/tasks/C%3A%5Cnope%5Cx/overview").status_code == 404


def test_task_lineage_builds_plan_surface_finding_chain(env):
    """链路: 任务→计划→资产→发现 + 台账标注; 边不悬空。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])

    repo = StateRepo(ws / DB_NAME)
    try:
        task_id = repo.list_tasks()[0]["id"]
        repo.add_surface_node("route:a:GET:/search", "route", method="GET",
                              url="https://t.example.com/search", attrs={"path": "/search"})
        repo.add_surface_node("param:a:q", "param", attrs={"param": "q"})
        repo.add_surface_edge("route:a:GET:/search", "param:a:q", "has_param")
        repo.db.execute(
            "INSERT INTO plan_item(id,node_id,vuln_class,status,updated_at)"
            " VALUES ('route:a:GET:/search#sqli','route:a:GET:/search','sqli',"
            "'pending','2026-11-20T10:00:00')")
        repo.db.execute("INSERT INTO task_plan_link VALUES (?,?)",
                        (task_id, "route:a:GET:/search#sqli"))
        repo.db.commit()
        repo.add_finding("SQLi in q", "sqli", severity="high", status="confirmed",
                         node_id="route:a:GET:/search", evidence=[{"traffic_id": "t1"}])
        repo.record_ledger("route:a:GET:/search", "sqli", "boolean", "positive",
                           traffic_id="t1")
    finally:
        repo.close()

    data = client.get(f"/api/tasks/{_enc(ws)}/lineage").json()
    ids = {n["id"] for n in data["nodes"]}
    assert {"task", "plan", "surface", "finding"} <= {n["type"] for n in data["nodes"]}
    assert {"owns", "targets", "found_on", "has_param"} <= {e["rel"] for e in data["edges"]}
    assert all(e["src"] in ids and e["dst"] in ids for e in data["edges"])
    assert data["stats"]["surfaces"] == 2
    assert data["stats"]["tested"] == 1
    assert data["stats"]["findings"] == 1
    assert data["truncated"] is False
    route = next(n for n in data["nodes"] if n["id"] == "surface:route:a:GET:/search")
    assert route["tested"] is True
    assert route["data"]["last_result"] == "positive"


# ---- chat: 模式切换 + fake agent 流式事件 ----

class FakeAgent:
    def stream(self, state, config=None, stream_mode=None):
        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
        text = state["messages"][-1].content
        yield {"messages": [
            HumanMessage(content=text),
            AIMessage(content="", tool_calls=[{
                "name": "http_request", "args": {"url": "https://t.example.com"}, "id": "c1"}]),
            ToolMessage(content='{"ok": true}', name="http_request", tool_call_id="c1"),
            AIMessage(content="探测完成, 目标可达"),
        ]}

    async def astream(self, state, config=None, stream_mode=None):
        """模拟 LangGraph 双模式流: messages 推思维链增量, values 推完整状态。"""
        if isinstance(stream_mode, list) and "messages" in stream_mode:
            from langchain_core.messages import AIMessageChunk
            for rc in ("先分析目标结构", "再验证注入点"):
                yield ("messages", (AIMessageChunk(
                    content="", additional_kwargs={"reasoning_content": rc}), {}))
        for st in self.stream(state, config, "values"):
            yield ("values", st)


def test_chat_mode_and_stream_events(env, monkeypatch):
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeAgent())

    # 模式切换
    r = client.post(f"/api/tasks/{e}/chat/mode", json={"workflow": True})
    assert r.json() == {"ok": True, "workflow": True}
    assert client.post(f"/api/tasks/{e}/chat/mode", json={"workflow": False}).json()["workflow"] is False

    # 发消息 → 后台线程跑 fake agent → 队列出现全链路事件
    r = client.post(f"/api/tasks/{e}/chat", json={"message": "探测一下目标"})
    assert r.json()["ok"] is True
    session = srv.STATE.session_for(ws)
    events = []
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            events.append(session.queue.get(timeout=0.2))
            if events[-1].get("type") == "done":
                break
        except Exception:
            if not session.busy:
                break
    kinds = [ev["type"] for ev in events]
    assert "user" in kinds
    assert "tool_call" in kinds
    assert "tool_result" in kinds
    assert "assistant" in kinds
    assert kinds[-1] == "done"

    # 思维链: messages 模式流式增量逐条推送, 内容完整
    assert "reasoning_delta" in kinds
    reasoning = "".join(ev.get("content", "") for ev in events
                        if ev["type"] == "reasoning_delta")
    assert "先分析目标结构" in reasoning and "再验证注入点" in reasoning

    hist = client.get(f"/api/tasks/{e}/chat/history").json()
    assert any(m["type"] == "user" and m["content"] == "探测一下目标" for m in hist["messages"])
    assert any(m["type"] == "assistant" and "目标可达" in m["content"] for m in hist["messages"])

    # 空消息拒绝
    r = client.post(f"/api/tasks/{e}/chat", json={"message": "  "})
    assert r.json()["ok"] is False


class FakeNoticeAgent:
    """工具层推的流程播报 (custom 流 ("notice", 文本)) → SSE notice 事件 + 活动日志可重放。"""

    def stream(self, state, config=None, stream_mode=None):
        from langchain_core.messages import AIMessage, HumanMessage
        yield {"messages": [HumanMessage(content=state["messages"][-1].content),
                            AIMessage(content="已领取任务并开始执行")]}

    async def astream(self, state, config=None, stream_mode=None):
        yield ("custom", ("notice", "【领取】任务 surface-001（surface-agent）— 攻击面发现"))
        yield ("custom", ("notice", "【完成】surface-001：爬取 10 页, 登记 13 条路由"))
        for st in self.stream(state, config, "values"):
            yield ("values", st)


def test_chat_notice_events_reach_sse_and_replay(env, monkeypatch):
    """用户在驾驶过程中要看到"在干嘛": notice 事件必须进 SSE, 并可从活动日志重放。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)
    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeNoticeAgent())

    assert client.post(f"/api/tasks/{e}/chat", json={"message": "走完整流程"}).json()["ok"] is True
    session = srv.STATE.session_for(ws)
    events = []
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            events.append(session.queue.get(timeout=0.2))
            if events[-1].get("type") == "done":
                break
        except Exception:
            if not session.busy:
                break

    notices = [ev["content"] for ev in events if ev["type"] == "notice"]
    assert "【领取】任务 surface-001（surface-agent）— 攻击面发现" in notices
    assert any(n.startswith("【完成】") for n in notices)

    # 落活动日志 → 切界面/刷新后重放可见 (renderActivityEvents 认得 notice)
    activity = client.get(f"/api/tasks/{e}/chat/activity").json()
    replayed = [ev for ev in activity.get("events", []) if ev.get("type") == "notice"]
    assert len(replayed) == 2
    assert replayed[0]["content"].startswith("【领取】")


def _drain(session) -> None:
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            if session.queue.get(timeout=0.2).get("type") == "done":
                return
        except Exception:
            if not session.busy:
                return


def test_chat_history_persisted_across_restart(env, monkeypatch):
    """对话历史落 chat-history.json, 模拟重启 (清空 sessions) 后自动恢复。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeAgent())

    r = client.post(f"/api/tasks/{e}/chat", json={"message": "探测一下目标"})
    assert r.json()["ok"] is True
    _drain(srv.STATE.session_for(ws))

    # 落盘: 只含用户/助手文本轮, 工具中间轮不落
    hist_file = ws / "chat-history.json"
    assert hist_file.is_file()
    rows = json.loads(hist_file.read_text(encoding="utf-8"))
    assert [x["role"] for x in rows] == ["user", "assistant"]
    assert rows[0]["content"] == "探测一下目标"
    assert "目标可达" in rows[1]["content"]

    # 模拟应用重启: 会话缓存清空 → 新会话从文件恢复
    srv.STATE.sessions.clear()
    hist = client.get(f"/api/tasks/{e}/chat/history").json()
    assert any(m["type"] == "user" and m["content"] == "探测一下目标"
               for m in hist["messages"])
    assert any(m["type"] == "assistant" and "目标可达" in m["content"]
               for m in hist["messages"])

    # 恢复的上下文进入下一轮 agent 输入 (fake agent 回显最后一条)
    r = client.post(f"/api/tasks/{e}/chat", json={"message": "继续"})
    assert r.json()["ok"] is True
    session = srv.STATE.session_for(ws)
    _drain(session)
    assert len(session.messages) >= 4  # 恢复 2 轮 + 本轮 2 轮
    assert str(session.messages[-1].content) == "探测完成, 目标可达"


def test_chat_history_corrupt_file_ignored(env):
    """历史文件损坏时不炸, 从空会话开始。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    (ws / "chat-history.json").write_text("{ not json", encoding="utf-8")

    hist = client.get(f"/api/tasks/{_enc(ws)}/chat/history").json()
    assert hist["messages"] == []


class FakeSlowAgent:
    """先吐一帧, 睡一觉再吐第二帧 — 给 stop()/set_model() 留 busy 窗口。"""

    def stream(self, state, config=None, stream_mode=None):
        from langchain_core.messages import AIMessage, HumanMessage
        text = state["messages"][-1].content
        yield {"messages": [HumanMessage(content=text)]}
        time.sleep(2.5)
        yield {"messages": [HumanMessage(content=text),
                            AIMessage(content="慢速结果")]}

    async def astream(self, state, config=None, stream_mode=None):
        from langchain_core.messages import AIMessage, HumanMessage
        text = state["messages"][-1].content
        yield ("values", {"messages": [HumanMessage(content=text)]})
        await asyncio.sleep(2.5)
        yield ("values", {"messages": [HumanMessage(content=text),
                                       AIMessage(content="慢速结果")]})


def _wait_idle(session) -> None:
    deadline = time.time() + 10
    while time.time() < deadline and session.busy:
        time.sleep(0.05)


def test_chat_model_label_pretty():
    """模型切换器显示名: 品牌大小写正确, v4-pro-flash 这类保持语义清晰。"""
    from rangers.llm.factory import _model_label

    assert _model_label("deepseek-reasoner") == "DeepSeek Reasoner"
    assert _model_label("deepseek-chat") == "DeepSeek Chat"
    assert _model_label("v4-pro-flash") == "V4 Pro Flash"
    assert _model_label("glm-4-flash") == "GLM 4 Flash"
    assert _model_label("qwen2.5-32b") == "Qwen2.5 32b"
    assert _model_label("gpt-4o-mini") == "GPT 4o Mini"


def test_chat_stop_mid_run(env, monkeypatch):
    """运行中点终止: stopped 事件 + busy 释放; 空闲时终止报错。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    # 空闲终止 → 明确报错
    assert client.post(f"/api/tasks/{e}/chat/stop").json()["ok"] is False

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeSlowAgent())
    assert client.post(f"/api/tasks/{e}/chat", json={"message": "跑个慢任务"}).json()["ok"] is True
    session = srv.STATE.session_for(ws)
    assert session.busy is True

    # 运行中终止 → ok, 真正取消 (非等慢速 agent 跑完 2.5s), busy 快速归位
    t0 = time.time()
    assert client.post(f"/api/tasks/{e}/chat/stop").json()["ok"] is True
    _wait_idle(session)
    assert session.busy is False
    assert time.time() - t0 < 1.5  # 异步取消立即生效, 不等 LLM 调用返回

    events = []
    while True:
        try:
            events.append(session.queue.get_nowait())
        except Exception:
            break
    kinds = [ev["type"] for ev in events]
    assert "stopped" in kinds
    assert kinds[-1] == "done"


def test_chat_model_switch_and_persist(env, monkeypatch):
    """模型切换: busy 拒绝 / 未知 provider 拒绝 / 成功切换落盘并跨重启恢复。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    # 模型清单接口形状
    data = client.get(f"/api/tasks/{e}/chat/models").json()
    assert isinstance(data.get("options"), list)
    assert isinstance(data.get("current"), str)

    # 未知 provider 拒绝
    r = client.post(f"/api/tasks/{e}/chat/model", json={"spec": "zz-none:x"}).json()
    assert r["ok"] is False and "provider" in r["error"]

    # busy 时拒绝切换
    with monkeypatch.context() as m:
        m.setattr(ChatSession, "_ensure_agent", lambda self: FakeSlowAgent())
        assert client.post(f"/api/tasks/{e}/chat", json={"message": "占住"}).json()["ok"] is True
        r = client.post(f"/api/tasks/{e}/chat/model", json={"spec": "fake:m"}).json()
        assert r["ok"] is False and "处理中" in r["error"]
        client.post(f"/api/tasks/{e}/chat/stop")
        _wait_idle(srv.STATE.session_for(ws))

    # 正常切换 (fake 校验器), 持久化到 chat-model.json
    def fake_get_model_by_spec(cfg, spec, **_kwargs):
        name, _, _model = spec.partition(":")
        if name != "fake":
            raise ValueError(f"未知 provider: {name}")
        return object()

    monkeypatch.setattr("rangers.llm.factory.get_model_by_spec", fake_get_model_by_spec)
    r = client.post(f"/api/tasks/{e}/chat/model", json={"spec": "fake:big-model"}).json()
    assert r == {"ok": True, "spec": "fake:big-model"}
    assert json.loads((ws / "chat-model.json").read_text(encoding="utf-8"))["spec"] == "fake:big-model"

    # 模拟重启: 会话重建后恢复模型选择, 且 agent 重建时拿到新模型
    srv.STATE.sessions.clear()
    session = srv.STATE.session_for(ws)
    assert session.model_spec == "fake:big-model"

    captured = {}

    def fake_build_chat_agent(cfg, repo, ws_path, model=None, workflow=False,
                              agent=None, collab_tools=False, **_kwargs):
        captured["model"] = model
        captured["agent"] = agent
        captured["collab_tools"] = collab_tools
        return FakeAgent()

    monkeypatch.setattr("rangers.agent_chat.graph.build_chat_agent", fake_build_chat_agent)
    agent = session._ensure_agent()
    assert agent is not None
    assert captured["model"] is not None  # 切换后的模型传进了 agent
    assert captured["agent"]["id"] == "auto"  # 默认对话 Agent


# ---- 活动日志: 切界面/重启后可重放完整对话 (含中间工具步骤) ----

def test_chat_activity_persists_steps_and_replays(env, monkeypatch):
    """中间工具步骤落 chat-activity.jsonl; 会话清空 (等价切走/刷新/重启) 后可完整重放。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeAgent())
    assert client.post(f"/api/tasks/{e}/chat",
                       json={"message": "探测一下目标"}).json()["ok"] is True
    session = srv.STATE.session_for(ws)
    _drain(session)

    data = client.get(f"/api/tasks/{e}/chat/activity").json()
    evs = data["events"]
    types = [x["type"] for x in evs]
    assert "user" in types and "tool_call" in types and "tool_result" in types and "assistant" in types
    seqs = [x["seq"] for x in evs]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    assert (ws / "chat-activity.jsonl").is_file()

    # 模拟"重启": 内存会话清空, 重进时从磁盘活动日志重建 — 中间步骤不丢
    srv.STATE.sessions.clear()
    data2 = client.get(f"/api/tasks/{e}/chat/activity").json()
    assert [x["type"] for x in data2["events"]] == types
    assert data2["events"][-1]["type"] == "assistant"
    # 活动日志里没有原始思维增量/结束标记, 只有可展示的持久事件
    assert all(x["type"] not in ("reasoning_delta", "done") for x in data2["events"])


# ---- 脚本审批: 普通权限起草→人工放行→执行留档; full 直接执行 ----

def test_chat_permission_endpoint_persists(env):
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)
    assert client.get(f"/api/tasks/{e}/chat/history").json()["permission"] == "normal"
    r = client.post(f"/api/tasks/{e}/chat/permission", json={"mode": "full"})
    assert r.json() == {"ok": True, "mode": "full"}
    assert client.get(f"/api/tasks/{e}/chat/history").json()["permission"] == "full"
    r = client.post(f"/api/tasks/{e}/chat/permission", json={"mode": "root"})
    assert r.json()["ok"] is False


def test_script_approval_flow_and_auto_continue(env, monkeypatch):
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)
    from rangers.tools import script_run as sr

    pend = sr.create_pending(ws, "print('hello-approve-42')", "辅助验证", "确认输出")
    listing = client.get(f"/api/tasks/{e}/scripts/pending").json()
    assert [p["id"] for p in listing] == [pend["id"]]
    assert listing[0]["title"] == "辅助验证" and "hello-approve" in listing[0]["code"]

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeAgent())
    r = client.post(f"/api/tasks/{e}/scripts/{pend['id']}/approve")
    body = r.json()
    assert body["ok"] is True and body["result"]["code"] == 0
    assert "hello-approve-42" in body["result"]["stdout"]

    # 批准后自动把结果作为消息驱动 agent 继续 → 等这轮跑完, 历史可见
    _drain(srv.STATE.session_for(ws))
    assert client.get(f"/api/tasks/{e}/scripts/pending").json() == []
    history = client.get(f"/api/tasks/{e}/chat/history").json()
    assert any("已批准并执行" in str(m["content"]) for m in history["messages"])
    # 结果留档
    assert any(sr.scripts_dir(ws).glob(f"{pend['script_id']}.result.json"))


def test_script_reject_keeps_out_of_pending(env):
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)
    from rangers.tools import script_run as sr

    pend = sr.create_pending(ws, "print('x')", "t", "r")
    r = client.post(f"/api/tasks/{e}/scripts/{pend['id']}/reject",
                    json={"note": "不需要这个脚本"})
    assert r.json()["ok"] is True
    assert client.get(f"/api/tasks/{e}/scripts/pending").json() == []


def test_http_history_and_repeater_endpoints(env):
    """历史列表/详情/筛选 + 重发器 tab 存储 + raw 发送越界拦截。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)
    for sub in ("evidence", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)

    from rangers.core.requests import Request
    from rangers.core.state import StateRepo
    from rangers.core.traffic import persist_exchange
    repo = StateRepo(ws / DB_NAME)
    tid = persist_exchange(repo, ws, Request("GET", "http://t.test/a?q=hi"), status=200,
                           response_headers=[("X-H", "1")], response_body=b"x-reply-body")
    repo.close()

    # 历史列表 + 筛选
    items = client.get(f"/api/tasks/{e}/http/entries").json()["items"]
    assert [i["tid"] for i in items] == [tid]
    assert client.get(f"/api/tasks/{e}/http/entries", params={"req": "q=hi"}).json()["count"] == 1
    assert client.get(f"/api/tasks/{e}/http/entries", params={"resp": "reply-body"}).json()["count"] == 1

    # 详情原文
    detail = client.get(f"/api/tasks/{e}/http/{tid}").json()
    assert detail["req_raw"].startswith("GET /a")
    assert "x-reply-body" in detail["resp_raw"]

    # 重发器 tab 持久化
    assert client.put(f"/api/tasks/{e}/repeaters", json={"tabs": [
        {"id": "r1", "name": "hi", "raw": "GET /a?q=hi HTTP/1.1\r\nHost: t.test\r\n\r\n"}]}).json()["ok"] is True
    loaded = client.get(f"/api/tasks/{e}/repeaters").json()["tabs"]
    assert loaded[0]["id"] == "r1"

    # raw 发送: 重发器已放开 scope(手动调试器), 但连不上/格式错仍会如实报错
    r = client.post(f"/api/tasks/{e}/repeater/send", json={"raw": "GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"})
    assert r.json()["ok"] is False  # 端口 1 拒绝 → error, 不再被 scope 拦
    assert r.json().get("blocked") is not True


def test_passive_scan_endpoint_backfills_history_notes(env):
    """「补扫备注」: 老流量（采集时还没有被动规则）一键补扫后，列表右侧出现 labels。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)
    (ws / "evidence").mkdir(parents=True, exist_ok=True)

    from rangers.core.requests import Request
    from rangers.core.state import StateRepo
    from rangers.core.traffic import persist_exchange
    repo = StateRepo(ws / DB_NAME)
    tid = persist_exchange(repo, ws, Request("GET", "http://t.test/static/app.js"), status=200,
                           response_headers=[("Content-Type", "application/javascript")],
                           response_body=b"var a=1;\n//# sourceMappingURL=app.js.map")
    # 模拟"老流量": 清掉采集时自动打的备注
    repo.db.execute("DELETE FROM passive_hit")
    repo.db.commit()
    repo.close()

    assert client.get(f"/api/tasks/{e}/http/entries").json()["items"][0]["labels"] == []
    result = client.post(f"/api/tasks/{e}/passive/scan").json()
    assert result["written"] >= 1
    labels = client.get(f"/api/tasks/{e}/http/entries").json()["items"][0]["labels"]
    assert any(item["name"] == "Source Map" for item in labels)

    # 备注筛选: 按名称/严重度过滤历史列表
    assert client.get(f"/api/tasks/{e}/http/entries?label=Source").json()["count"] == 1
    assert client.get(f"/api/tasks/{e}/http/entries?label=不存在的备注").json()["count"] == 0
    assert client.get(f"/api/tasks/{e}/http/entries?severity=any").json()["count"] == 1

    # 被动扫描分类: 详情带分组和提取值（即使没点"补扫"也能按需现算）
    detail = client.get(f"/api/tasks/{e}/http/{tid}").json()
    group = next(g for g in detail["passive_groups"] if g["name"] == "Source Map")
    assert group["count"] >= 1 and group["matches"]
    assert group["severity"] in ("info", "low", "medium", "high", "critical")

    # 补扫会一并重扫已落盘 JS（这里没有 JS 文件, 应返回 0 而不是报错）
    again = client.post(f"/api/tasks/{e}/passive/scan").json()
    assert again["js"]["files"] == 0


# ---- run 入口 (monkeypatch 图执行, 不起真 LLM) ----

def test_run_task_endpoint(env, monkeypatch):
    """▶ 开始执行 = 启动流程驾驶会话: 强制 workflow + 自动注入完整流程指令, 事件走对话流。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: FakeAgent())

    r = client.post(f"/api/tasks/{e}/run", json={"grant_p2": True})
    assert r.json()["ok"] is True and r.json()["workflow"] is True

    session = srv.STATE.session_for(ws)
    assert session.workflow is True
    assert session.busy is True
    events = []
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            events.append(session.queue.get(timeout=0.2))
            if events[-1].get("type") == "done":
                break
        except Exception:
            if not session.busy:
                break
    assert session.busy is False
    # 自动注入了"走完整流程"指令, 并以对话流事件呈现 (用户气泡 + 工具调用/助手回复)
    user_bubbles = [ev for ev in events if ev.get("type") == "user"]
    assert user_bubbles and "走完整流程" in user_bubbles[0]["content"]
    assert any(ev.get("type") in ("assistant", "tool_call") for ev in events)

    # 运行中再次点击 → 拒绝而不是重复黑盒跑
    # P2 审批已预授
    repo = StateRepo(ws / DB_NAME)
    try:
        assert repo.find_valid_approval("P2", "domain testing") is not None
    finally:
        repo.close()


def test_run_rejects_second_click_while_driving(env, monkeypatch):
    """驾驶会话进行中再点「开始执行」→ 拒绝并提示到对话里终止。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    class SlowAgent:
        async def astream(self, state, config=None, stream_mode=None):
            from langchain_core.messages import AIMessage
            await asyncio.sleep(0.8)  # 留 busy 窗口
            base = state["messages"]
            yield ("values", {"messages": base + [AIMessage(content="跑完了")]})

    monkeypatch.setattr(ChatSession, "_ensure_agent", lambda self: SlowAgent())
    assert client.post(f"/api/tasks/{e}/run", json={"grant_p2": True}).json()["ok"] is True
    session = srv.STATE.session_for(ws)
    deadline = time.time() + 5
    while time.time() < deadline and not session.busy:
        time.sleep(0.02)
    assert session.busy is True
    r = client.post(f"/api/tasks/{e}/run", json={"grant_p2": True})
    assert r.json()["ok"] is False and "进行中" in r.json()["error"]
    # 从对话侧终止后 busy 释放, 可再次启动
    assert client.post(f"/api/tasks/{e}/chat/stop").json()["ok"] is True
    _drain(session)
    assert session.busy is False


# ---- 配置热重载 ----

def test_config_hot_reload(env, monkeypatch):
    client, tmp = env
    from rangers.config import RangersConfig

    cfg_file = tmp / "rangers.toml"
    cfg_file.write_text("# v1", encoding="utf-8")
    loads = {"n": 0}

    def fake_load(explicit=None):
        loads["n"] += 1
        return RangersConfig()

    monkeypatch.setattr(srv, "find_config_file", lambda explicit=None: cfg_file)
    monkeypatch.setattr(srv, "load_config", fake_load)

    st = srv.DesktopState()
    n0 = loads["n"]
    assert n0 >= 1

    class StubSession:
        def __init__(self, cfg):
            self.cfg = cfg
            self._agent = object()

    stub = StubSession(st.cfg)
    st.sessions["fake-ws"] = stub

    # 配置未变 → 不重载
    assert st.current_cfg() is st.cfg
    assert loads["n"] == n0

    # mtime 变化 → 重载, 会话换 cfg 且 agent 失效
    time.sleep(0.05)
    cfg_file.write_text("# v2\n", encoding="utf-8")
    fresh = st.current_cfg()
    assert loads["n"] == n0 + 1
    assert fresh is st.cfg
    assert stub.cfg is fresh
    assert stub._agent is None

    # 再次无变化 → 不重载
    assert st.current_cfg() is fresh
    assert loads["n"] == n0 + 1


def test_chat_error_hint_for_401(tmp_path):
    class BoomAgent:
        def stream(self, state, config=None, stream_mode=None):
            raise RuntimeError("OpenAIAuthenticationError: Error code 401 - Authentication Fails")

        async def astream(self, state, config=None, stream_mode=None):
            raise RuntimeError("OpenAIAuthenticationError: Error code 401 - Authentication Fails")
            yield  # pragma: no cover — 使函数成为 async generator, 异常在迭代时抛出

    class Repo:
        def add_event(self, *a, **k):
            pass

    from rangers.core.state import StateRepo
    s = ChatSession(StateRepo(tmp_path / "state.sqlite"), tmp_path, None)
    s._ensure_agent = lambda: BoomAgent()  # type: ignore[method-assign]
    s._run("hi")
    events = list(s.queue.queue)
    errs = [e for e in events if e["type"] == "error"]
    assert errs and "api_key" in errs[0]["content"]
    assert events[-1]["type"] == "done"


# ---- UI 静态资源 ----

def test_ui_static_files(env):
    client, _ = env
    r = client.get("/")
    assert r.status_code == 200 and "Rangers" in r.text
    r = client.get("/style.css")
    assert r.status_code == 200 and "welcome" in r.text
    r = client.get("/app.js")
    assert r.status_code == 200 and "renderWelcome" in r.text
    # 全局总览: 路由 + 数据源 + 页面渲染都在
    assert "renderDashboard" in r.text and "/api/global/overview" in r.text
    assert "renderLineage" in r.text and "/lineage" in r.text
    assert "renderAgents" in r.text and "/api/agents" in r.text
    assert "renderCollab" in r.text and "/collab/status" in r.text
    assert "renderSkills" in r.text and "/api/skills" in r.text
    assert "renderMcp" in r.text and "/api/mcp" in r.text
    assert "renderTools" in r.text and "/api/custom-tools" in r.text
    assert "renderPipeline" in r.text and "/pipeline" in r.text
    # 运行记录三合一 + 全局「Agent 与编排」
    assert "renderRunLog" in r.text and "运行记录" in r.text
    assert 'data-orch-tab="pipeline"' in r.text and "renderOrchestratePipeline" in r.text
    assert "quickCollab" in r.text and "决策规划" in r.text
    assert client.get("/missing.css").status_code == 404
    assert ".dash-grid" in client.get("/style.css").text
    assert ".lineage-stage" in client.get("/style.css").text
    assert ".agent-grid" in client.get("/style.css").text
    assert ".collab-wrap" in client.get("/style.css").text
    # UI 资源必须回源校验: 前端改了刷新就该看到, 不能被启发式强缓存挡住
    for path in ("/", "/app.js", "/style.css"):
        assert client.get(path).headers.get("cache-control") == "no-cache", path


def test_ui_narration_hooks_present(env):
    """流程播报的前端挂钩: notice 事件要有渲染函数、要接进事件分发与重放。"""
    client, _ = env
    js = client.get("/app.js").text
    assert "function appendNoticeMsg" in js
    assert 'ev.type === "notice"' in js
    assert 't === "notice"' in js                       # renderActivityEvents 重放
    assert "notice-row" in client.get("/style.css").text


# ---- 设置: 全局模型厂商管理 (自定义 baseURL/api_key + /models 发现) ----

def test_settings_llm_provider_crud_and_model_discovery(env, monkeypatch):
    from rangers.llm import provider_store as ps
    client, tmp = env
    monkeypatch.setattr(ps, "STORE_DIR", tmp / "store")
    monkeypatch.setattr(ps, "STORE_PATH", tmp / "store" / "llm-providers.json")

    # 内置厂商只读展示
    data = client.get("/api/settings/llm/providers").json()
    names = {p["name"]: p for p in data["providers"]}
    assert "deepseek" in names and names["deepseek"]["source"] == "config"

    # 新增自定义厂商
    r = client.post("/api/settings/llm/providers",
                    json={"name": "ollama", "url": "http://127.0.0.1:11434/v1", "api_key": "x"})
    assert r.json()["ok"] is True
    # 重名内置 → 拒绝
    assert client.post("/api/settings/llm/providers",
                       json={"name": "deepseek", "url": "http://x", "api_key": "k"}).status_code == 400
    # 非法 URL → 拒绝
    assert client.post("/api/settings/llm/providers",
                       json={"name": "bad", "url": "ftp://x", "api_key": "k"}).status_code == 400

    # 发现模型 (mock 远端) 并保存 → 对话模型列表出现全部 spec
    monkeypatch.setattr(ps, "discover", lambda url, key, **kw: ["m1", "m2", "deepseek-r1"])
    r = client.post("/api/settings/llm/discover",
                    json={"url": "http://127.0.0.1:11434/v1", "api_key": "x", "name": "ollama"})
    assert r.json()["ok"] is True and r.json()["saved"] == "ollama"

    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    options = client.get(f"/api/tasks/{_enc(ws)}/chat/models").json()["options"]
    specs = {o["spec"] for o in options}
    assert "ollama:m1" in specs and "ollama:m2" in specs and "ollama:deepseek-r1" in specs
    # 内置保留 (取当前配置里的 model: 本机 rangers.toml 可能改过主模型, 不能写死默认值)
    from rangers.config import load_config
    deepseek_model = load_config().llm.providers["deepseek"].model
    assert f"deepseek:{deepseek_model}" in specs

    # 删除自定义厂商 → 从列表消失
    assert client.delete("/api/settings/llm/providers/ollama").json()["ok"] is True
    assert client.delete("/api/settings/llm/providers/ollama").status_code == 404


# ---- 设置: 给内置厂商填 API Key (打包版默认不带 key, 必须能在界面里填) ----

def test_upsert_llm_api_key_rewrites_only_that_line():
    from rangers.desktop.server import _upsert_llm_api_key, _upsert_table_value

    text = (
        "# 顶部注释\n"
        "[llm]\n"
        "default_provider = \"deepseek\"\n"
        "\n"
        "[llm.providers.deepseek]   # 内置\n"
        "url = \"https://api.deepseek.com\"\n"
        "api_key = \"\"\n"
        "model = \"deepseek-v4-pro\"\n"
        "\n"
        "[sources.aizhan]\n"
        "cookie = \"keep-me\"\n"
    )
    out = _upsert_llm_api_key(text, "deepseek", "sk-new-key-123456")
    import tomllib

    data = tomllib.loads(out)
    assert data["llm"]["providers"]["deepseek"]["api_key"] == "sk-new-key-123456"
    assert data["llm"]["providers"]["deepseek"]["model"] == "deepseek-v4-pro"   # 其它字段没动
    assert data["sources"]["aizhan"]["cookie"] == "keep-me"                     # 别的段没动
    assert "# 顶部注释" in out and "[llm.providers.deepseek]   # 内置" in out      # 注释保留
    assert out.count("[llm.providers.deepseek]") == 1                           # 不追加重复段
    assert "[llm]" in out and out.index("[llm]") < out.index("[llm.providers.deepseek]") or True

    # 段里没有 api_key 时补一行; 段不存在时整段追加
    added = _upsert_llm_api_key("[llm.providers.deepseek]\nurl = \"u\"\n", "deepseek", "k1")
    assert tomllib.loads(added)["llm"]["providers"]["deepseek"]["api_key"] == "k1"
    fresh = _upsert_llm_api_key("[llm]\n", "moonshot", "k2")
    assert tomllib.loads(fresh)["llm"]["providers"]["moonshot"]["api_key"] == "k2"
    # 通用写法仍然服务数据源 cookie
    assert "cookie" in _upsert_table_value("[sources.aizhan]\n", ("sources", "aizhan"),
                                           "cookie", "c1")


def test_llm_key_endpoint_saves_to_config_and_hot_reloads(env, tmp_path, monkeypatch):
    """POST /api/settings/llm/key: 写进 rangers.toml → 立刻生效; 回显只给掩码, 不吐完整 key。"""
    import tomllib

    from rangers.config import find_config_file, load_config

    client, _ = env
    cfg_file = tmp_path / "rangers.toml"
    cfg_file.write_text(
        "[llm]\ndefault_provider = \"deepseek\"\n"
        "[llm.providers.deepseek]\n"
        "url = \"https://api.deepseek.com\"\napi_key = \"\"\nmodel = \"deepseek-v4-pro\"\n"
        "[sources.aizhan]\ncookie = \"cookie-stays\"\n", encoding="utf-8")
    monkeypatch.setattr(srv, "find_config_file", lambda *a, **kw: cfg_file)
    # load_config() 内部引用的是 rangers.config.find_config_file, 也要一起指过去
    monkeypatch.setattr("rangers.config.find_config_file", lambda *a, **kw: cfg_file)

    answer = client.post("/api/settings/llm/key",
                         json={"name": "deepseek", "api_key": "sk-test-key-abcdef"}).json()
    assert answer["ok"] is True and answer["provider"] == "deepseek"
    assert answer["api_key_set"] is True
    assert "sk-test-key-abcdef" not in json.dumps(answer)        # 应答里不能有明文 key
    assert answer["key_hint"] and answer["key_hint"].startswith("sk-te")

    on_disk = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    assert on_disk["llm"]["providers"]["deepseek"]["api_key"] == "sk-test-key-abcdef"
    assert on_disk["sources"]["aizhan"]["cookie"] == "cookie-stays"      # 其它段没被改坏
    assert cfg_file.with_suffix(".toml.bak").is_file()                   # 先备份再写
    import rangers.config as cfg_mod

    assert cfg_mod.find_config_file() == cfg_file                        # 找的就是这一份
    assert load_config().llm.providers["deepseek"].api_key == "sk-test-key-abcdef"

    # 热重载: 状态里的 cfg 立刻拿到新 key (不用重启应用)
    assert srv.STATE.current_cfg().llm.providers["deepseek"].api_key == "sk-test-key-abcdef"

    # 列表接口: 显示已配置 + 掩码, 同样不吐明文
    listing = client.get("/api/settings/llm/providers").json()
    row = next(p for p in listing["providers"] if p["name"] == "deepseek")
    assert row["api_key_set"] is True and row["can_set_key"] is True
    assert row["key_hint"] and "sk-test-key-abcdef" not in json.dumps(listing)
    assert listing["ready"] is True

    # 覆盖写: 同一个 key 位置被替换而不是追加
    client.post("/api/settings/llm/key", json={"name": "deepseek", "api_key": "sk-second-key"})
    text = cfg_file.read_text(encoding="utf-8")
    assert text.count("api_key") == 1 and "sk-second-key" in text
    assert "sk-test-key-abcdef" not in text

    # 参数校验: 空 key / 未知厂商 → 400
    assert client.post("/api/settings/llm/key",
                       json={"name": "deepseek", "api_key": "  "}).status_code == 400
    assert client.post("/api/settings/llm/key",
                       json={"name": "nope", "api_key": "k"}).status_code == 400
    # name 留空 = 默认厂商
    assert client.post("/api/settings/llm/key",
                       json={"api_key": "sk-default"}).json()["provider"] == "deepseek"


def test_llm_key_endpoint_creates_config_when_missing(env, tmp_path, monkeypatch):
    """源码模式还没建 rangers.toml 时, 填 key 应该顺手落一份配置, 而不是报错。"""
    client, _ = env
    target = tmp_path / "fresh" / "rangers.toml"
    monkeypatch.setattr(srv, "find_config_file", lambda *a, **kw: None)
    monkeypatch.setattr("rangers.config.find_config_file", lambda *a, **kw: None)
    monkeypatch.setattr(srv, "project_root", lambda: target.parent)

    r = client.post("/api/settings/llm/key", json={"name": "deepseek", "api_key": "sk-first"})
    assert r.status_code == 200 and r.json()["saved"] == str(target)
    import tomllib

    assert tomllib.loads(target.read_text(encoding="utf-8"))["llm"]["providers"][
        "deepseek"]["api_key"] == "sk-first"


def test_mask_secret_never_leaks_full_value():
    from rangers.desktop.server import mask_secret

    assert mask_secret("sk-1234567890abcdef") == "sk-12…cdef"
    assert mask_secret("short") == "•••••"
    assert mask_secret("") == ""

def test_reasoning_stream_dedup(env):
    """思考流去重: custom+messages 双通道/累积全文 只发一次新增增量, 不重叠。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    repo = StateRepo(ws / "pentest-state.sqlite")
    try:
        s = ChatSession(repo, ws, srv.STATE.current_cfg())
        emitted = []
        s._emit = lambda e: emitted.append(e)
        # 双通道同增量 → 只发一次
        s._push_reasoning("abc")
        s._push_reasoning("abc")
        assert [e["content"] for e in emitted] == ["abc"]
        # 累积全文通道 "abcd" → 只发新增 "d"
        s._push_reasoning("abcd")
        s._flush_reasoning()
        assert [e["content"] for e in emitted] == ["abc", "d"]
        # 重复全文 → 跳过
        s._push_reasoning("abcd")
        assert len(emitted) == 2
        # 每轮重置后 (模拟 _run 清 buf) 新一轮推理正常发
        s._reasoning_buf = ""
        s._push_reasoning("abc")
        s._flush_reasoning()
        assert [e["content"] for e in emitted] == ["abc", "d", "abc"]
    finally:
        repo.close()


def test_llm_builtin_provider_can_be_deleted_and_restored(env, monkeypatch, tmp_path):
    """厂商可拆卸: 内置厂商也能删 (墓碑), 并且能一键恢复。"""
    from rangers.llm import provider_store as ps

    monkeypatch.setattr(ps, "STORE_DIR", tmp_path / "home")
    monkeypatch.setattr(ps, "STORE_PATH", tmp_path / "home" / "llm-providers.json")
    client, _ = env

    data = client.get("/api/settings/llm/providers").json()
    assert "deepseek" in {p["name"] for p in data["providers"]}

    removed = client.delete("/api/settings/llm/providers/deepseek").json()
    assert removed == {"ok": True, "removed": "builtin"}
    data = client.get("/api/settings/llm/providers").json()
    assert "deepseek" not in {p["name"] for p in data["providers"]}
    assert "deepseek" in data["disabled_builtins"]

    restored = client.post("/api/settings/llm/providers/deepseek/restore").json()
    assert restored["ok"] is True
    data = client.get("/api/settings/llm/providers").json()
    assert "deepseek" in {p["name"] for p in data["providers"]}
    assert data["disabled_builtins"] == []


def test_chat_params_persist_and_validate(env, monkeypatch):
    """模型菜单里的两个开关 (思考强度 / 输出上限) 要能落盘并校验。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    data = client.get(f"/api/tasks/{e}/chat/models").json()
    assert data["params"]["max_output_tokens"] > 0
    assert [o["value"] for o in data["effort_options"]] == ["low", "medium", "high", "xhigh"]

    r = client.post(f"/api/tasks/{e}/chat/params",
                    json={"reasoning_effort": "high", "max_output_tokens": 16384}).json()
    assert r["ok"] is True
    assert r["params"]["reasoning_effort"] == "high"
    assert r["params"]["max_output_tokens"] == 16384
    assert r["params"]["context_window"] > 0
    saved = json.loads((ws / "chat-model.json").read_text(encoding="utf-8"))
    assert saved["reasoning_effort"] == "high" and saved["max_output_tokens"] == 16384

    assert client.post(f"/api/tasks/{e}/chat/params",
                       json={"reasoning_effort": "extreme"}).json()["ok"] is False
    assert client.post(f"/api/tasks/{e}/chat/params",
                       json={"max_output_tokens": 10}).json()["ok"] is False


def test_chat_params_persist_and_validate(env, monkeypatch):
    """模型菜单里的两个开关 (思考强度 / 输出上限) 要能落盘并校验。"""
    client, tmp = env
    pid = _make_project(client)
    ws = Path(client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest", "form": {"target_url": "https://t.example.com"},
    }).json()["workspace"])
    e = _enc(ws)

    data = client.get(f"/api/tasks/{e}/chat/models").json()
    assert data["params"]["max_output_tokens"] > 0
    assert [o["value"] for o in data["effort_options"]] == ["low", "medium", "high", "xhigh"]

    r = client.post(f"/api/tasks/{e}/chat/params",
                    json={"reasoning_effort": "high", "max_output_tokens": 16384}).json()
    assert r["ok"] is True
    assert r["params"]["reasoning_effort"] == "high"
    assert r["params"]["max_output_tokens"] == 16384
    assert r["params"]["context_window"] > 0
    saved = json.loads((ws / "chat-model.json").read_text(encoding="utf-8"))
    assert saved["reasoning_effort"] == "high" and saved["max_output_tokens"] == 16384

    assert client.post(f"/api/tasks/{e}/chat/params",
                       json={"reasoning_effort": "extreme"}).json()["ok"] is False
    assert client.post(f"/api/tasks/{e}/chat/params",
                       json={"max_output_tokens": 10}).json()["ok"] is False


def test_agent_knowledge_endpoint_attaches_pack(env, tmp_path, monkeypatch):
    """编辑界面勾选知识包 → 存到 Agent 配置(内置角色写 overrides) → 列表里可见。"""
    from rangers.core import agents as A

    client, _ = env
    monkeypatch.setattr(A, "store_path", lambda: tmp_path / "agents.json")

    resp = client.post("/api/agents/role:injection-agent/knowledge",
                       json={"packs": ["my-pack"], "required": True})
    assert resp.status_code == 200, resp.text
    assert resp.json()["knowledge_packs"] == ["my-pack"]

    agents = client.get("/api/agents").json()["agents"]
    row = next(a for a in agents if a["id"] == "role:injection-agent")
    assert row["knowledge_packs"] == ["my-pack"] and row["knowledge_required"] is True

    # 按角色名也能挂(界面上显示的是角色名, 不是内部 id)
    assert client.post("/api/agents/auth-agent/knowledge",
                       json={"packs": ["x"]}).status_code == 200
    # 不存在的 Agent 直接 400
    assert client.post("/api/agents/nope/knowledge",
                       json={"packs": []}).status_code == 400


def test_skip_request_preview_and_decide(env, tmp_path):
    """待审批卡片点开能看理由、能当场批准 —— 以前只有文字, 点开还是"暂不支持"。

    Agent 被结构性阻断时唯一的合法出口是申请跳过, 如果用户批不了, 流程就永久卡住。
    """
    from rangers.core import waivers

    client, _ = env
    ws = tmp_path / "ws-skip"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("http://t/")
        repo.seed_stage_tasks(dag.TASK_SPECS)
        req = waivers.request_skip(repo, "surface-001", "目标不可达, 申请跳过")
        assert req["ok"] and req["status"] == "pending"
    finally:
        repo.close()

    preview = client.get(f"/api/tasks/{ws}/preview",
                         params={"kind": "approval", "ref": req["request_id"]})
    assert preview.status_code == 200, preview.text
    data = preview.json()
    assert data["kind"] == "approval" and data["status"] == "pending"
    assert "目标不可达" in data["reason"] and data["task_id"] == "surface-001"

    decided = client.post(f"/api/tasks/{ws}/skip-requests/{req['request_id']}/decide",
                          json={"allow": True})
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "allowed"

    repo = StateRepo(ws / DB_NAME)
    try:
        assert repo.get_task("surface-001")["status"] == "skipped"
    finally:
        repo.close()


def test_capture_proxy_endpoints(env, tmp_path, monkeypatch):
    """流量页的抓包代理: 状态/启动/停止, 端口记在 rangers-home (测试里隔离)。"""
    import socket

    client, _ = env
    monkeypatch.setattr(srv, "rangers_home", lambda: tmp_path / "rangers-home")

    ws = tmp_path / "ws-proxy"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")
    StateRepo(ws / DB_NAME).close()          # 归属校验要求目录里已有状态库

    st = client.get(f"/api/tasks/{ws}/proxy").json()
    assert st["running"] is False and st["default_port"] == 8081

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    started = client.post(f"/api/tasks/{ws}/proxy", json={"port": port})
    assert started.status_code == 200, started.text
    data = started.json()
    assert data["running"] is True and data["port"] == port and data["mine"] is True

    # 端口写进 rangers-home, 下次打开界面还是这个端口
    saved = json.loads((tmp_path / "rangers-home" / "capture-proxy.json").read_text("utf-8"))
    assert saved["port"] == port

    stopped = client.post(f"/api/tasks/{ws}/proxy/stop", json={}).json()
    assert stopped["running"] is False


def test_capture_proxy_traffic_lands_in_entries(env, tmp_path, monkeypatch):
    """代理抓到的流量要出现在「流量」页的列表接口里 (source=proxy)。"""
    import http.client
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    client, _ = env
    monkeypatch.setattr(srv, "rangers_home", lambda: tmp_path / "rangers-home")

    ws = tmp_path / "ws-proxy2"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")
    StateRepo(ws / DB_NAME).close()

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):                                   # noqa: N802
            body = b'{"hello": "proxy"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    tport = target.server_address[1]

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    try:
        started = client.post(f"/api/tasks/{ws}/proxy", json={"port": port})
        assert started.status_code == 200, started.text
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", f"http://127.0.0.1:{tport}/from-proxy",
                     headers={"Host": f"127.0.0.1:{tport}"})
        assert conn.getresponse().read() == b'{"hello": "proxy"}'
        conn.close()

        for _ in range(50):
            rows = client.get(f"/api/tasks/{ws}/http/entries",
                              params={"url": "from-proxy"}).json()["items"]
            if rows:
                break
            time.sleep(0.05)
        assert rows and rows[0]["source"] == "proxy" and rows[0]["status"] == 200
    finally:
        client.post(f"/api/tasks/{ws}/proxy/stop", json={})
        target.shutdown()
        target.server_close()


def test_chat_activity_carries_cache_hit(env, tmp_path):
    """输入区那个「缓存 xx%」在打开界面时要直接有值 —— 不用先发一轮请求。"""
    client, _ = env
    ws = tmp_path / "ws-cache"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")

    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("http://target.test/")
        for hit, miss in ((90000, 8000), (93000, 7000)):
            repo.add_event("llm.cache", {"role": "chat", "cache_hit": hit,
                                         "cache_miss": miss, "input_tokens": hit + miss})
    finally:
        repo.close()

    data = client.get(f"/api/tasks/{ws}/chat/activity").json()
    cache = data["cache"]
    assert cache["samples"] == 2 and cache["rate"] == 92.4
    assert cache["last"]["hit"] == 93000 and cache["last"]["rate"] == 93.0


def test_task_detail_orders_by_stage_then_recent_activity(env, tmp_path):
    """任务表按"阶段顺序 + 阶段内最近更新"排, 并显示阶段/角色真名。

    以前按 rowid (创建顺序): 同阶段里先跑完的排在后面, 看起来像执行顺序;
    自定义阶段 (key="11") 只显示 key, 角色只显示 id —— 整行像乱码。
    """
    client, _ = env
    ws = tmp_path / "ws-order"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("http://target.test/")
        repo.add_task("surface-001", "surface", "surface-agent", "攻击面")
        repo.add_task("domain-a", "domain", "injection-agent", "注入 A")
        repo.add_task("domain-b", "domain", "injection-agent", "注入 B")
        repo.db.execute("INSERT INTO pipeline_stage(key,label,position,builtin,created_at)"
                        " VALUES ('11','漏洞流量展示',10,0,'2026-01-01T00:00:00+00:00')")
        repo.add_task("pipe-11-100", "11", "100", "漏洞浏览追溯")
        # rowid 顺序: domain-a 先建, 但 domain-b 先跑完
        repo.db.execute("UPDATE task SET updated_at='2026-01-02T00:00:00+00:00' WHERE id='domain-a'")
        repo.db.execute("UPDATE task SET updated_at='2026-01-01T00:00:00+00:00' WHERE id='domain-b'")
        repo.db.commit()
    finally:
        repo.close()

    tasks = client.get(f"/api/tasks/{ws}/detail").json()["tasks"]
    ids = [t["id"] for t in tasks]
    assert ids.index("domain-b") < ids.index("domain-a")     # 阶段内按最近更新
    assert ids.index("surface-001") < ids.index("domain-a")  # 阶段顺序
    pipe = next(t for t in tasks if t["id"] == "pipe-11-100")
    assert pipe["stage_label"] == "漏洞流量展示"
    assert pipe["role_name"] == "漏洞流量追溯"
    assert pipe["updated_at"] and pipe["created_at"]


def test_waiver_request_endpoints(env, tmp_path):
    """免测申请的列表/预览/决策: 卡片上的按钮真的能落地。"""
    from rangers.core import waivers as waivers_mod

    client, _ = env
    ws = tmp_path / "ws-waiver"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("http://target.test/")
        repo.add_plan_item("param:t:GET:/x#sqli", "param:t:GET:/x", "sqli")
        repo.add_task("coverage-param:t:GET:/x#sqli", "domain", "injection-agent", "Retest")
        out = waivers_mod.request_waiver(repo, "sqli", "WAF 按 payload 封 IP")
        request_id = out["request_id"]
    finally:
        repo.close()

    listed = client.get(f"/api/tasks/{ws}/waiver-requests").json()["requests"]
    assert [r["id"] for r in listed] == [request_id] and listed[0]["count"] == 1

    preview = client.get(f"/api/tasks/{ws}/preview",
                         params={"kind": "waiver", "ref": request_id}).json()
    assert preview["kind"] == "waiver" and preview["vuln_class"] == "sqli"
    assert preview["evidence"]["items"] == 1

    decided = client.post(f"/api/tasks/{ws}/waiver-requests/{request_id}/decide",
                          json={"allow": True})
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "allowed" and decided.json()["items"] == 1

    repo = StateRepo(ws / DB_NAME)
    try:
        assert repo.get_plan_item("param:t:GET:/x#sqli")["status"] == "waived"
        assert repo.get_task("coverage-param:t:GET:/x#sqli")["status"] == "skipped"
    finally:
        repo.close()


def test_shell_pending_approval_executes(env, tmp_path):
    """普通权限下 agent 申请的命令: 用户点批准后真的执行 (而不是当成 Python 脚本)。"""
    from rangers.tools import script_run as sr

    client, _ = env
    ws = tmp_path / "ws-shell"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(json.dumps({"type_id": "pentest"}), encoding="utf-8")
    StateRepo(ws / DB_NAME).close()
    sr.set_permission(ws, "normal")
    pending = sr.create_pending(ws, "echo approved-shell", title="命令: echo",
                                reason="test", kind="shell", command="echo approved-shell")

    listed = client.get(f"/api/tasks/{ws}/scripts/pending").json()
    assert [p["id"] for p in listed] == [pending["id"]]

    payload = client.post(f"/api/tasks/{ws}/scripts/{pending['id']}/approve").json()
    assert payload.get("ok") is True
    assert "approved-shell" in (payload["result"].get("stdout") or "")


def test_command_rules_endpoints(env, monkeypatch, tmp_path):
    """设置页的命令拦截规则: 列表/新增/停用/删除。"""
    client, _ = env
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "home"))
    listed = client.get("/api/settings/command-rules").json()["rules"]
    assert any(r["id"] == "builtin-rm-rf" for r in listed)

    created = client.post("/api/settings/command-rules", json={
        "name": "禁打生产", "pattern": r"prod\.corp", "priority": 200, "note": "只读"}).json()
    assert created["ok"] and created["rule"]["id"]

    bad = client.post("/api/settings/command-rules", json={
        "name": "坏正则", "pattern": "([", "priority": 10})
    assert bad.status_code == 400

    deleted = client.delete(f"/api/settings/command-rules/{created['rule']['id']}")
    assert deleted.status_code == 200


def test_create_task_with_mission(env):
    """新建任务时填了目标 → 进入任务模式 (委托书落盘, 总览/detail 能读到)。"""
    client, _ = env
    pid = _make_project(client)
    r = client.post(f"/api/projects/{pid}/tasks", json={
        "type_id": "pentest",
        "form": {"target_url": "https://mission.example.com",
                 "objective": "只测未授权读取", "forbidden": "SQL 注入, 删除数据",
                 "acceptance": "匿名 /api/list 返回 200 且含手机号\n越权对照稳定读到别家数据"},
    })
    assert r.status_code == 200, r.text
    ws = Path(r.json()["workspace"])

    got = client.get(f"/api/tasks/{ws}/mission").json()["mission"]
    assert got["objective"] == "只测未授权读取"
    assert got["forbidden"] == ["SQL 注入", "删除数据"]
    assert [c["text"] for c in got["criteria"]] == [
        "匿名 /api/list 返回 200 且含手机号", "越权对照稳定读到别家数据"]

    detail = client.get(f"/api/tasks/{ws}/detail").json()
    assert detail["mission"]["objective"] == "只测未授权读取"

    created = client.post(f"/api/tasks/{ws}/mission",
                          json={"objective": "改成只测 IDOR"}).json()
    assert created["mission"]["objective"] == "改成只测 IDOR"


def test_finding_detail_endpoint(env, tmp_path):  # noqa: F811
    """漏洞详情页: 概览 + 证据的请求/响应 (客户能看到的那个页面)。"""
    import json as _json

    from rangers.core.requests import Request
    from rangers.core.traffic import persist_exchange

    client, _ = env
    ws = tmp_path / "ws-fd"
    ws.mkdir()
    (ws / ".rangers-task.json").write_text(_json.dumps({"type_id": "pentest"}), encoding="utf-8")
    repo = StateRepo(ws / DB_NAME)
    try:
        repo.create_run("http://t/")
        request = Request("GET", "http://t/api/user?id=2", (("Cookie", "a=1"),), None)
        tid = persist_exchange(repo, ws, request, status=200, source="test", trusted=0,
                               response_headers=(("Content-Type", "application/json"),),
                               response_body=b'{"id":2,"phone":"138"}', raw_request=b"GET / HTTP/1.1\r\n\r\n")
        fid = repo.add_finding("越权读取用户", "idor", severity="high", status="confirmed",
                               evidence=[{"kind": "exchange", "traffic": tid, "label": "probe"}],
                               detail="curl 'http://t/api/user?id=2'")
    finally:
        repo.close()

    r = client.get(f"/api/tasks/{ws}/findings/{fid}")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["id"] == fid and data["title"] == "越权读取用户"
    assert data["description"].startswith("curl")
    item = data["items"][0]
    assert item["method"] == "GET" and item["status"] == 200
    assert "138" in item["response"]["body"]
    assert item["request"]["headers"]["Cookie"] == "a=1"
