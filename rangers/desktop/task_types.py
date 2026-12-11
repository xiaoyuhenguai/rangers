"""桌面应用任务类型注册表 (可插拔核心)。

新增任务类型 = register_task_type(TaskTypeSpec(...)) + 一个 create handler,
不改核心代码。二期模块 (recon/sweep/miniapp/mobile) 注册时把 available=False
换成 True 即可出现在 UI。

**视图声明**: 每个类型用 `tabs` 列出它真正用得上的工作区页签, 前端只渲染这些
(小分析型任务不再显示浏览器/重发器/历史); `needs_browser` 决定"一键执行"是否预热
浏览器; `runnable` 决定是否显示流程驾驶按钮 (一次性分析类任务创建时已跑完)。

create handler 契约: (project_dir: Path, form: dict) -> dict(ws, repo, name, target)
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core.paths import DB_NAME, default_port
from rangers.core.state import StateRepo
from rangers.modules.recon import service as recon_service

# 工作区页签全集 + 常用子集 (前端按 spec.tabs 渲染)
# 页面 = 人看的视图。内置浏览器不再单独成页 (它只是个独立窗口 + 流量来源),
# 需要时从「流量」页的「打开内置浏览器」进。
ALL_TABS = ("overview", "runs", "chat", "http", "repeater", "reports")
CHAT_TABS = ("overview", "runs", "chat", "reports")        # 情报/分析型: 无流量无浏览器
INTERACTIVE_TABS = ("overview", "runs", "chat", "http", "repeater", "reports")  # 有流量但不跟浏览器走查
STATIC_TABS = ("overview", "chat", "reports")                # 纯静态分析 (APK/小程序)
TASK_META_FILE = ".rangers-task.json"                        # workspace 侧记录任务类型
ANALYSIS_FILE = ".rangers-analysis.json"                     # workspace 侧记录"分析中/进度/失败"

# 各类型自己的流程阶段 (总览页流水线用); 空 = 用渗透评估的十阶段 (dag.STAGES)
PIPELINE_RECON = (("intel", "企业情报"), ("icp", "备案/反查"), ("subdomain", "子域名"),
                  ("sameip", "同IP反查"), ("probe", "存活指纹"), ("candidates", "候选清单"))
PIPELINE_MINIAPP = (("unpack", "解包"), ("apis", "接口提取"), ("secrets", "密钥扫描"),
                    ("report", "报告"))
PIPELINE_MOBILE = (("unpack", "解包"), ("manifest", "清单解析"), ("secrets", "密钥扫描"),
                   ("hosts", "API 域名"), ("report", "报告"))
PIPELINE_APITEST = (("import", "导入流量"), ("routes", "路由梳理"), ("test", "接口测试"),
                    ("verify", "结果验证"), ("report", "报告"))
PIPELINE_SWEEP = (("load", "加载候选"), ("filter", "优先级过滤"), ("init", "批量建任务"),
                  ("plan", "计划报告"))


@dataclass
class FieldSpec:
    name: str
    label: str
    kind: str = "text"          # text | url | path | textarea
    required: bool = True
    placeholder: str = ""
    default: str = ""
    help: str = ""


@dataclass
class TaskTypeSpec:
    type_id: str
    title: str
    icon: str
    description: str
    fields: list[FieldSpec] = field(default_factory=list)
    available: bool = True      # False = 二期占位, UI 置灰显示
    default_mode: str = "chat"  # 进入任务后默认模式: auto | chat | workflow
    needs_target: bool = True   # 是否需要 scope 目标
    # ---- 视图/能力声明 (前端据此裁界面, 不再一切套渗透视图) ----
    tabs: tuple[str, ...] = ALL_TABS   # 该任务用得到的页签
    needs_browser: bool = True         # 一键执行是否预热真浏览器走查
    runnable: bool = True              # 是否显示"流程驾驶"按钮
    entry_hint: str = ""               # runnable=False 时按钮位置的说明文案
    id_prefix: str = ""                # workspace target 的 scheme 前缀 (recon:// 等)
    # ---- 流程 / 创建行为 ----
    pipeline: tuple[tuple[str, str], ...] = ()   # 该任务自己的流程阶段 (空=渗透十阶段)
    done_event: str = ""               # 表示"分析完成"的事件 kind
    async_create: bool = False         # True: 创建只建工作区, 分析放后台跑 (避免创建卡住)
    tool_groups: tuple[str, ...] = ()
    prompt_sections: tuple[str, ...] = ()
    executor: str = ""

    def __post_init__(self):
        from rangers.core.capabilities import profile_for
        profile = profile_for(self.type_id)
        self.tool_groups = self.tool_groups or profile.tool_groups
        self.prompt_sections = self.prompt_sections or profile.prompt_sections
        self.executor = self.executor or profile.executor


_REGISTRY: dict[str, TaskTypeSpec] = {}
_HANDLERS: dict[str, object] = {}


def register_task_type(spec: TaskTypeSpec, handler=None) -> None:
    from rangers.core.capabilities import PROFILES, AgentProfile
    PROFILES[spec.type_id] = AgentProfile(spec.tool_groups, spec.prompt_sections, spec.executor)
    _REGISTRY[spec.type_id] = spec
    if handler is not None:
        _HANDLERS[spec.type_id] = handler


def list_task_types() -> list[TaskTypeSpec]:
    return [ _REGISTRY[k] for k in sorted(_REGISTRY) ]


def get_task_type(type_id: str) -> TaskTypeSpec | None:
    return _REGISTRY.get(type_id)


def spec_to_dict(spec: TaskTypeSpec) -> dict:
    return {
        "type_id": spec.type_id, "title": spec.title, "icon": spec.icon,
        "description": spec.description, "available": spec.available,
        "default_mode": spec.default_mode, "needs_target": spec.needs_target,
        "tabs": list(spec.tabs or ALL_TABS), "needs_browser": spec.needs_browser,
        "runnable": spec.runnable, "entry_hint": spec.entry_hint,
        "pipeline": [{"key": k, "label": v} for k, v in (spec.pipeline or ())],
        "done_event": spec.done_event, "async_create": spec.async_create,
        "tool_groups": list(spec.tool_groups), "prompt_sections": list(spec.prompt_sections),
        "executor": spec.executor,
        "fields": [vars(f) for f in spec.fields],
    }


# ---- workspace 初始化 (任务通用底座) ----

def write_task_meta(ws: Path, type_id: str, **extra) -> None:
    """把任务类型写进 workspace (侧文件), 供列表/界面按类型裁视图。

    `extra` 可存该任务的输入 (如测绘任务的 `query`), 供不自动跑的任务在面板里回填目标。
    """
    try:
        payload = {"type_id": type_id, **extra}
        (ws / TASK_META_FILE).write_text(json.dumps(payload, ensure_ascii=False),
                                         encoding="utf-8")
    except OSError:
        pass


def read_task_meta(ws: Path) -> dict:
    path = ws / TASK_META_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def infer_type_id(ws: Path, target_url: str | None = None) -> str:
    """任务类型: 侧文件优先; 老 workspace 按 target scheme 兜底推断。"""
    meta = read_task_meta(ws).get("type_id")
    if meta:
        return str(meta)
    target = (target_url or "")
    if target.startswith("recon://"):
        return "recon"
    if target.startswith("miniapp://"):
        return "miniapp"
    if target.startswith("mobile://"):
        return "mobile"
    if target.startswith("sweep://"):
        return "sweep"
    return "pentest"


# ---- 后台分析 (任务创建不再卡界面) ----
#
# 资产测绘/解包这类任务的分析要跑几十秒到几分钟 (第三方接口 + 几十台探活)。
# 同步跑在创建请求里 = 界面转圈几分钟, 所以拆成两步:
#   1) 创建请求只建 workspace (毫秒级) 并立刻返回 analyzing=true;
#   2) 分析放后台线程, 阶段进度写进 workspace 的 ANALYSIS_FILE,
#      总览页据此点亮该任务自己的流程阶段 (pipeline), 失败也能如实显示原因。
_RUNNING: set[str] = set()
_LOCK = threading.Lock()


def read_analysis_state(ws: Path) -> dict:
    """读取后台分析状态 (running/done/failed + 当前阶段)。无文件 = 未跑过。"""
    from rangers.core.jobs import JOBS
    state = JOBS.status(ws)
    if state:
        return state
    path = Path(ws) / ANALYSIS_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, ValueError):
        return {}


def _atomic_write_text(path: Path, text: str) -> None:
    """原子替换写文件; Windows 上目标被读打开时 os.replace 会 ERROR_SHARING_VIOLATION
    (界面轮询就在读同一个文件), 所以重试几次, 实在换不掉就退化成直接写 (状态绝不能丢)。"""
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
    except OSError:
        return
    for attempt in range(6):
        try:
            os.replace(tmp, path)
            return
        except OSError:
            time.sleep(0.02 * (attempt + 1))
    try:
        path.write_text(text, encoding="utf-8")
        tmp.unlink(missing_ok=True)
    except OSError:
        pass


def write_analysis_state(ws: Path, **fields) -> dict:
    """写分析状态 (原子替换 + 每次更新 updated 时间戳)。"""
    ws = Path(ws)
    data = read_analysis_state(ws)
    data.update(fields)
    data["updated"] = time.time()
    try:
        _atomic_write_text(ws / ANALYSIS_FILE,
                           json.dumps(data, ensure_ascii=False, indent=2))
    except OSError:
        pass
    return data


def analysis_running(ws: Path | str) -> bool:
    """本进程里该 workspace 是否正在后台分析 (删除任务前要拦一下)。"""
    from rangers.core.jobs import JOBS
    return JOBS.running(ws)


def analysis_view(ws: Path, pipeline: tuple[tuple[str, str], ...] | None = None) -> dict:
    """给前端的分析状态: 阶段列表 + 已到第几个 + 是否在跑 + 失败原因。

    `pipeline` 省略时按 workspace 的任务类型自动取 (老 workspace 推断为渗透 = 空流程)。
    """
    if pipeline is None:
        spec = get_task_type(infer_type_id(Path(ws)))
        pipeline = spec.pipeline if spec else ()
    state = read_analysis_state(ws)
    stage = str(state.get("stage") or "")
    keys = [k for k, _ in pipeline]
    index = keys.index(stage) + 1 if stage in keys else (len(keys) if state.get("state") == "done" else 0)
    running = analysis_running(ws)
    status = str(state.get("state") or "")
    if state.get("job_id") and status in ("queued", "running", "cancelling"):
        running = True  # JobManager already reconciled process state with the workspace lease.
    if status == "running" and not running:
        # 状态说在跑, 但本进程没有对应任务: 刚更新过的视为"读取与收尾的竞态"(仍算跑),
        # 只有明显过期 (线程死了/进程重启残留) 才如实标成中断, 不留假转圈。
        try:
            fresh = (time.time() - float(state.get("updated") or 0)) <= 10
        except (TypeError, ValueError):
            fresh = False
        if fresh:
            running = True
        else:
            status = "interrupted"
    if status == "running" and not stage and keys:
        index = max(index, 1)
    return {
        "state": status,                    # "" | running | done | failed | interrupted
        "running": running,
        "label": str(state.get("label") or ""),
        "stage": stage,
        "stage_index": index,
        "stage_total": len(keys),
        "stage_label": dict(pipeline).get(stage, ""),
        "started": state.get("started"),
        "finished": state.get("finished"),
        "error": str(state.get("error") or ""),
        "job_id": state.get("job_id"),
        "can_retry": bool(state.get("descriptor")) and not running,
        "retry_mode": state.get("retry_mode"),
        "reused_steps": (state.get("result") or {}).get("reused_steps", 0),
    }


def start_analysis(ws: Path, label: str, work, *, descriptor=None, max_workers=3) -> bool:
    """在后台线程执行 `work(ws, repo, progress)`; 同 workspace 不重复启动。

    work 内部抛异常 = 分析失败: 状态写 failed 并落 analyze.failed 事件,
    界面能看到"为什么没产出", 而不是一个永远转圈的假象。
    """
    from rangers.core.jobs import JOBS
    return JOBS.submit(ws, label, work, descriptor=descriptor, max_workers=max_workers)


def init_workspace_in(project_dir: Path, name: str, target_url: str,
                      cfg: RangersConfig | None = None) -> tuple[Path, StateRepo]:
    """在项目目录下建 <name>/ workspace 并完成 run + scope + 任务种子。"""
    ws = project_dir / name
    for sub in ("evidence", "reports", "traffic"):
        (ws / sub).mkdir(parents=True, exist_ok=True)
    repo = StateRepo(ws / DB_NAME)
    if repo.get_run() is None:
        repo.create_run(target_url)
    parsed = urlparse(target_url)
    if parsed.scheme in ("http", "https") and parsed.hostname:
        host = parsed.hostname.lower()
        try:
            repo.add_scope_origin(parsed.scheme, host, default_port(target_url),
                                  note="task init 默认 origin")
        except Exception:
            pass
    if not repo.list_tasks():
        repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.add_event("task.created", {"target": target_url, "workspace": str(ws)})
    return ws, repo


def _slug(name: str) -> str:
    keep = [c if (c.isalnum() or c in ".-") else "-" for c in name.strip().lower()]
    slug = "".join(keep).strip("-.")
    return slug or "task"


# ---- 各类型 create handler ----

def _create_pentest(project_dir: Path, form: dict) -> dict:
    url = (form.get("target_url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("目标 URL 必须是 http(s):// 开头的完整地址")
    name = _slug(form.get("name") or parsed.hostname)
    ws, repo = init_workspace_in(project_dir, name, url)
    write_task_meta(ws, "pentest")
    objective = (form.get("objective") or "").strip()
    if objective:
        from rangers.core import mission as mission_mod
        forbidden = [x.strip() for x in str(form.get("forbidden") or "").replace("；", ",").split(",")
                     if x.strip()]
        acceptance = [line.strip() for line in
                      str(form.get("acceptance") or "").replace("；", "\n").splitlines()
                      if line.strip()]
        mission_mod.create(ws, objective=objective, target=url, forbidden=forbidden,
                           acceptance=acceptance)
        repo.add_event("mission.created", {"objective": objective[:200],
                                           "forbidden": forbidden})
    return {"ws": ws, "repo": repo, "name": name, "target": url,
            "mission": bool(objective)}


def save_recon_artifacts(workspace: Path, summary: dict) -> None:
    """把一次测绘产物搬进 workspace/reports (「报告」页读这里; 面板直接读 recon/<目标>/)。"""
    (workspace / "reports").mkdir(exist_ok=True)
    src_dir = Path(summary.get("out_dir") or "")
    for fname, dest in (("report.md", "recon-report.md"), ("assets.csv", "assets.csv"),
                        ("candidates.json", "candidates.json"),
                        ("company.json", "company.json"), ("sources.json", "sources.json")):
        src = src_dir / fname
        if src.is_file():
            (workspace / "reports" / dest).write_text(src.read_text(encoding="utf-8"),
                                                      encoding="utf-8")


def _create_recon(project_dir: Path, form: dict) -> dict:
    """资产测绘: 建 workspace + 记下目标 —— **不自动跑测绘**。

    测绘要打第三方源 (风鸟/爱站/站长之家) 并对存活主机探活, 属于"要不要现在打、打多深"的
    决定, 因此创建只准备任务: 目标回填进「测绘」页签, 用户点【查询】才开始跑 (后台线程 +
    阶段进度见总览)。这样也不会出现"建了任务就在后台默默打一堆接口"的情况。
    """
    target = (form.get("target") or form.get("domain") or "").strip()
    target = target.removeprefix("https://").removeprefix("http://").split("/")[0]
    if not target:
        raise ValueError("请填写公司名 / 域名 / IP")
    kind = recon_service.classify(target)
    if kind == "domain":
        target = target.lower()          # 域名统一小写 (报告目录/去重都依赖它)
        if "." not in target:
            raise ValueError("请输入有效域名, 如 example.com")

    name = _slug(form.get("name") or target)
    ws_label = f"recon://{name}"
    ws, repo = init_workspace_in(project_dir, name, ws_label)
    write_task_meta(ws, "recon", query=target)      # 目标存起来 → 面板输入框自动回填
    repo.add_event("recon.pending", {
        "target": target,
        "hint": "任务已就绪, 未自动测绘 — 到「测绘」页签点【查询】开始",
    })
    repo.add_event("task.hint", {
        "mode": "chat",
        "hint": f"资产测绘任务已创建 (目标: {target}) — 到「测绘」页签点【查询】开始测绘; "
                "开关可按需打开: 控股子公司(展开关联企业) / 端口扫描(主动) / Web指数 / 代理",
    })
    return {"ws": ws, "repo": repo, "name": name, "target": ws_label, "analyzing": False}


def _create_apitest(project_dir: Path, form: dict) -> dict:
    url = (form.get("base_url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("API 基础地址必须是 http(s):// 开头")
    name = _slug(form.get("name") or f"api-{parsed.hostname}")
    ws, repo = init_workspace_in(project_dir, name, url)
    write_task_meta(ws, "apitest")
    har = (form.get("har_path") or "").strip()
    if har:
        from rangers.tools import importers

        src = Path(har)
        if not src.is_file():
            raise ValueError(f"HAR 文件不存在: {har}")
        n = importers.import_har(repo, ws, src)
        repo.add_event("task.import", {"har": har, "traffic": n})
    return {"ws": ws, "repo": repo, "name": name, "target": url}


def _write_hosts(workspace: Path, apis: list[dict]) -> None:
    """把发现的 API 域名落一份清单: 用户点"纳入范围"时直接读它, 不在前端重算。"""
    try:
        hosts = []
        for item in apis:
            sample = str(item.get("sample") or "")
            scheme = sample.split("://", 1)[0] if "://" in sample else "https"
            hosts.append({"host": item["host"],
                          "scheme": scheme if scheme in ("http", "https") else "https",
                          "count": item.get("count", 0)})
        (workspace / "miniapp").mkdir(parents=True, exist_ok=True)
        (workspace / "miniapp" / "hosts.json").write_text(
            json.dumps(hosts, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def _write_miniapp_status(workspace: Path, **fields) -> None:
    try:
        (workspace / "miniapp").mkdir(parents=True, exist_ok=True)
        path = workspace / "miniapp" / "status.json"
        data = {}
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                data = {}
        data.update(fields)
        data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def miniapp_work(workspace: Path, wrepo: StateRepo, progress, spec: dict,
                 name: str) -> None:
    """小程序分析: 先看源码目录, 再按路径, 最后按名字找包。

    找不到包不再让任务创建失败 —— 任务先建好, 用户去微信打开一次小程序,
    再点"重新找包"即可 (spec 存在 miniapp/request.json 里)。
    """
    from rangers.modules.miniapp import analyze as analyze_mod
    from rangers.modules.miniapp import service as miniapp_service

    source = (spec.get("source") or "").strip()
    raw = (spec.get("wxapkg") or "").strip()
    keyword = (spec.get("keyword") or "").strip()
    cache_dir = (spec.get("cache_dir") or "").strip()

    if source and Path(source).is_dir():
        progress("analyze")
        result = analyze_mod.analyze_tree(Path(source), progress=progress)
        out_dir = workspace / "miniapp"
        out_dir.mkdir(parents=True, exist_ok=True)
        report = analyze_mod.write_report(out_dir, name, result)
        (workspace / "reports").mkdir(exist_ok=True)
        (workspace / "reports" / "miniapp-report.md").write_text(
            Path(report).read_text(encoding="utf-8"), encoding="utf-8")
        _write_hosts(workspace, result.get("apis") or [])
        _write_miniapp_status(workspace, state="done", mode="source", files=result.get("files"))
        wrepo.add_event("miniapp.analyzed", {
            "source": source, "mode": "source", "files": result.get("files"),
            "apis": [a["host"] for a in result["apis"]][:20]})
        wrepo.add_event("task.hint", {
            "mode": "chat",
            "hint": f"小程序源码分析完成: API 域名 {len(result['apis'])} 个 — "
                    "见 报告→小程序报告; 确认授权后可在总览把域名纳入范围, 直接在本对话里测"})
        return

    pkg = Path(raw) if raw else None
    if pkg is None:
        progress("find-package")
        found = miniapp_service.resolve(keyword, extra=Path(cache_dir) if cache_dir else None)
        if not found.get("ok"):
            reason = "ambiguous" if found.get("reason") == "ambiguous" else "not_found"
            _write_miniapp_status(
                workspace, state="waiting_package", keyword=keyword, reason=reason,
                candidates=(found.get("candidates") or [])[:8])
            wrepo.add_event("miniapp.waiting", {"keyword": keyword, "reason": reason})
            wrepo.add_event("task.hint", {
                "mode": "chat",
                "hint": f"没找到「{keyword}」的包: 先在 PC 微信打开一次该小程序 (保持登录), "
                        "然后在总览点「重新找包」; 也可以直接填 AppID 或包路径重试"})
            return
        pkg = Path(found["path"])
        wrepo.add_event("miniapp.resolved", {"keyword": keyword, "path": str(pkg)})

    progress("unpack")
    result = miniapp_service.run_package(pkg, workspace / "miniapp", name=name, progress=progress)
    (workspace / "reports").mkdir(exist_ok=True)
    (workspace / "reports" / "miniapp-report.md").write_text(
        Path(result["report"]).read_text(encoding="utf-8"), encoding="utf-8")
    _write_hosts(workspace, result.get("apis") or [])
    from rangers.core import secret_actions
    leads = secret_actions.record(wrepo, result.get("secrets") or [],
                                  source=f"miniapp:{pkg.name}")
    _write_miniapp_status(workspace, state="done", mode="package", source=str(pkg),
                          files=result.get("files"), secret_leads=leads)
    wrepo.add_event("miniapp.analyzed", {
        "source": str(pkg), "files": result["files"],
        "apis": [a["host"] for a in result["apis"]][:20],
        "secret_kinds": sorted({s["kind"] for s in result["secrets"]})})
    wrepo.add_event("task.hint", {
        "mode": "chat",
        "hint": f"小程序分析完成: API 域名 {len(result['apis'])} 个, "
                f"硬编码密钥 {len(result['secrets'])} 个 (生成 {leads} 条待验证线索) — "
                "见 报告→小程序报告; 用 secret_leads 逐条验, 确认授权后可在总览把 API 域名"
                "纳入范围, 直接在本对话里测"})


def _create_miniapp(project_dir: Path, form: dict) -> dict:
    raw = (form.get("wxapkg_path") or "").strip().strip('"')
    keyword = (form.get("name") or "").strip()
    source = (form.get("source_dir") or "").strip().strip('"')
    cache_dir = (form.get("cache_dir") or "").strip().strip('"')
    if not raw and not keyword and not source:
        raise ValueError("填个小程序名称就行 (如 keep)，或给源码目录 / wxapkg 路径")
    if source and not Path(source).is_dir():
        raise ValueError(f"源码目录不存在: {source}")
    if raw and not Path(raw).is_file():
        raise ValueError(f"wxapkg 文件不存在: {raw}")

    stem = ""
    if raw:
        pkg_path = Path(raw)
        stem = (pkg_path.parent.name if pkg_path.stem in ("__APP__", "app")
                and pkg_path.parent.name else pkg_path.stem)
    name = _slug(form.get("name") or stem or (Path(source).name if source else "") or "miniapp")
    target = f"miniapp://{name}"
    ws, repo = init_workspace_in(project_dir, name, target)
    write_task_meta(ws, "miniapp")
    repo.close()

    spec = {"keyword": keyword, "wxapkg": raw, "source": source, "cache_dir": cache_dir}
    try:
        (ws / "miniapp").mkdir(exist_ok=True)
        (ws / "miniapp" / "request.json").write_text(
            json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass

    def work(workspace: Path, wrepo: StateRepo, progress) -> None:
        miniapp_work(workspace, wrepo, progress, spec, name)

    return {"ws": ws, "repo": None, "name": name, "target": target, "analyzing": True,
            "deferred": {"label": f"小程序分析: {name}", "work": work}}


def _create_mobile(project_dir: Path, form: dict) -> dict:
    raw = (form.get("apk_path") or "").strip().strip('"')
    if not raw:
        raise ValueError("请填写 APK 文件路径")
    apk = Path(raw)
    if not apk.is_file():
        raise ValueError(f"APK 文件不存在: {raw}")
    import zipfile

    try:
        with zipfile.ZipFile(apk) as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                raise ValueError("不是有效 APK (缺 AndroidManifest.xml)")
    except zipfile.BadZipFile as exc:
        raise ValueError("不是有效的 zip/APK 文件") from exc

    name = _slug(form.get("name") or apk.stem)
    target = f"mobile://{name}"
    ws, repo = init_workspace_in(project_dir, name, target)
    write_task_meta(ws, "mobile")
    repo.close()

    def work(workspace: Path, wrepo: StateRepo, progress) -> None:
        from rangers.modules.mobile import service

        result = service.run_apk(apk, workspace / "mobile", name=name, progress=progress)
        (workspace / "reports").mkdir(exist_ok=True)
        (workspace / "reports" / "mobile-report.md").write_text(
            Path(result["report"]).read_text(encoding="utf-8"), encoding="utf-8")
        wrepo.add_event("mobile.analyzed", {
            "source": str(apk), "package": result["package"],
            "components": len(result["components"]),
            "exported": len(result["exported_components"]),
            "deep_links": [f"{d['scheme']}://{d['host'] or '*'}"
                           for d in result["deep_links"]][:10],
            "api_hosts": [h["host"] for h in result["api_hosts"]][:20],
            "secret_kinds": sorted({s["kind"] for s in result["secrets"]}),
        })
        wrepo.add_event("task.hint", {
            "mode": "chat",
            "hint": f"APK 分析完成: 组件 {len(result['components'])} 个 "
                    f"(导出 {len(result['exported_components'])}), "
                    f"深链 {len(result['deep_links'])}, "
                    f"API 域名 {len(result['api_hosts'])} 个, 密钥 {len(result['secrets'])} 个 — "
                    "见 报告→APP 报告; 对 API 域名建渗透测试任务继续 (确认授权后), "
                    "导出组件/深链是动态测试重点",
        })

    return {"ws": ws, "repo": None, "name": name, "target": target, "analyzing": True,
            "deferred": {"label": f"APK 静态分析: {name}", "work": work}}


def _create_sweep(project_dir: Path, form: dict) -> dict:
    raw = form.get("inputs") or ""
    inputs = [line.strip().strip('"') for line in raw.splitlines() if line.strip()]
    if not inputs:
        raise ValueError("请填写 candidates.json 路径或根域名 (每行一个)")
    for i in inputs:
        if i.endswith(".json"):
            if not Path(i).is_file():
                raise ValueError(f"candidates 文件不存在: {i}")
        elif "." not in i:
            raise ValueError(f"无效输入 (既不是 .json 也不是域名): {i}")
    from rangers.modules.sweep import service as sweep_service

    first = inputs[0]
    stem = Path(first).parent.name if first.endswith(".json") else first
    name = _slug(form.get("name") or f"sweep-{stem}")
    target = f"sweep://{name}"
    ws, repo = init_workspace_in(project_dir, name, target)
    write_task_meta(ws, "sweep")
    repo.close()

    def work(workspace: Path, wrepo: StateRepo, progress) -> None:
        # 批量 pentest workspace 建在项目目录下 → 自动出现在项目任务列表
        result = sweep_service.plan_sweep(inputs, workspace / "sweep", ws_root=project_dir,
                                          progress=progress)
        (workspace / "reports").mkdir(exist_ok=True)
        (workspace / "reports" / "sweep-report.md").write_text(
            Path(result["summary"]).read_text(encoding="utf-8"), encoding="utf-8")
        plan = result["plan"]
        wrepo.add_event("sweep.planned", {
            "inputs": inputs, "candidates": plan["candidates_total"],
            "selected": result["selected"], "created": result["created"],
            "targets": [e["host"] for e in plan["targets"]][:30],
        })
        wrepo.add_event("task.hint", {
            "mode": "chat",
            "hint": f"联动计划完成: 候选 {plan['candidates_total']} → 选中 {result['selected']} "
                    f"(新建 workspace {result['created']} 个, 已出现在项目任务列表) — "
                    "见 报告→联动报告; 确认全部目标已授权后执行: "
                    f"rangers sweep execute {Path(result['out_dir']) / 'sweep-plan.json'} --yes",
        })

    return {"ws": ws, "repo": None, "name": name, "target": target, "analyzing": True,
            "deferred": {"label": f"批量联动计划: {name}", "work": work}}


# ---- 注册 (导入即注册) ----

register_task_type(TaskTypeSpec(
    type_id="pentest", title="渗透测试任务", icon="🛡️",
    description="完整评估: 攻击面 → 漏洞测试 → 验证 → 攻击链 → 报告",
    fields=[
        FieldSpec(name="name", label="任务名称", required=False,
                  placeholder="留空用目标主机名", kind="text"),
        FieldSpec(name="target_url", label="目标 URL", kind="url", required=True,
                  placeholder="https://target.example.com", help="须在授权范围内"),
        FieldSpec(name="objective", label="本次目标", kind="textarea", required=False,
                  placeholder="找出可未授权访问的敏感数据/可越权接口，输出补天格式报告",
                  help="填了就进入任务模式：agent 按目标自行推进，不用每轮说「继续」"),
        FieldSpec(name="forbidden", label="禁止项", kind="text", required=False,
                  placeholder="不做 SQL 注入(会封 IP)，不删业务数据",
                  help="逗号分隔；写进委托书，每次会话都会提醒"),
        FieldSpec(name="acceptance", label="验收标准", kind="textarea", required=False,
                  placeholder="匿名访问 /api/user/list 返回 200 且含手机号；越权对照能稳定读到非授权对象",
                  help="一行一条；报告前要逐条回答(达成需给证据)，避免「自称做完」"),
    ],
    default_mode="workflow",
    tabs=ALL_TABS, needs_browser=True, runnable=True,
), _create_pentest)

register_task_type(TaskTypeSpec(
    type_id="recon", title="资产测绘任务", icon="🔎",
    description="公司名/域名/IP → 企业情报 + 备案域名 + 子域 + 同IP反查 + 存活指纹 → 候选清单",
    fields=[
        FieldSpec(name="name", label="任务名称", required=False,
                  placeholder="留空用目标", kind="text"),
        FieldSpec(name="target", label="公司名 / 域名 / IP", required=True,
                  placeholder="某某科技有限公司 或 example.com 或 1.2.3.4",
                  help="公司名走企业情报(分支/投资/备案域名/小程序/APP); 域名走备案+子域+同IP; "
                       "需要 rangers.toml 配 [sources.*] cookie"),
    ],
    available=True, default_mode="chat", needs_target=False,
    tabs=("survey",) + CHAT_TABS, needs_browser=False, runnable=False,
    entry_hint="创建后到「测绘」页签点【查询】才开始跑 (目标已回填; 开关可选控股子公司/端口扫描/Web指数/代理)",
    pipeline=PIPELINE_RECON, done_event="recon.done", async_create=False,
), _create_recon)

register_task_type(TaskTypeSpec(
    type_id="apitest", title="接口测试任务", icon="🔌",
    description="API 基础地址 + 可选导入 HAR 流量, 对话式接口安全测试",
    fields=[
        FieldSpec(name="name", label="任务名称", required=False,
                  placeholder="留空自动命名", kind="text"),
        FieldSpec(name="base_url", label="API 基础地址", kind="url", required=True,
                  placeholder="https://api.example.com"),
        FieldSpec(name="har_path", label="HAR 流量文件 (可选)", kind="path",
                  required=False, placeholder="抓包导出的 .har 文件路径"),
    ],
    default_mode="chat", tabs=INTERACTIVE_TABS, needs_browser=False, runnable=True,
    pipeline=PIPELINE_APITEST,
), _create_apitest)

register_task_type(TaskTypeSpec(
    type_id="mobile", title="APP 测试任务", icon="📱",
    description="APK 静态分析: 导出组件/深链/API 域名/硬编码密钥/签名",
    fields=[
        FieldSpec(name="name", label="任务名称", required=False, kind="text",
                  placeholder="留空用 APK 文件名"),
        FieldSpec(name="apk_path", label="APK 文件", kind="path", required=True,
                  placeholder="待测应用的 .apk 文件路径",
                  help="产出: 导出组件/深链/API 域名清单/硬编码密钥; "
                       "动态抓包与接口测试后续接入"),
    ],
    available=True, default_mode="chat", needs_target=False,
    tabs=STATIC_TABS, needs_browser=False, runnable=False,
    entry_hint="静态分析型任务: 创建即解包, 结果见 报告→APP 报告",
    pipeline=PIPELINE_MOBILE, done_event="mobile.analyzed", async_create=True,
), _create_mobile)

register_task_type(TaskTypeSpec(
    type_id="sweep", title="批量联动任务", icon="🕸️",
    description="candidates/域名 → 优先级过滤 → 批量初始化渗透任务 (计划, 不主动测试)",
    fields=[
        FieldSpec(name="name", label="任务名称", required=False, kind="text",
                  placeholder="留空自动命名"),
        FieldSpec(name="inputs", label="输入 (每行一个)", kind="textarea", required=True,
                  placeholder="recon/example.com/candidates.json\nexample.com",
                  help="每行一个: 资产测绘/探测产出的 candidates.json 路径或根域名; "
                       "选中的高价值候选会在本项目下逐个建渗透测试任务"),
    ],
    available=True, default_mode="chat", needs_target=False,
    tabs=CHAT_TABS, needs_browser=False, runnable=False,
    entry_hint="计划型任务: 生成批量计划后, 确认授权再按提示执行",
    pipeline=PIPELINE_SWEEP, done_event="sweep.planned", async_create=True,
), _create_sweep)

register_task_type(TaskTypeSpec(
    type_id="miniapp", title="小程序任务", icon="🧩",
    description="wxapkg 解包: API 域名清单 + 硬编码密钥提取 + 报告",
    fields=[
        FieldSpec(name="name", label="小程序名称", required=False, kind="text",
                  placeholder="如 keep、某某研修平台（模糊即可）",
                  help="会去 PC 微信缓存里按标题/AppID 找包；找不到就先在微信里打开一次该小程序"),
        FieldSpec(name="wxapkg_path", label="或直接指定包路径 (可选)", kind="path",
                  required=False, placeholder="PC 微信缓存里的 .wxapkg 文件",
                  help="明确知道包在哪时再填；留空则按名称自动找"),
        FieldSpec(name="source_dir", label="或给源码目录 (可选)", kind="path",
                  required=False, placeholder="已解包/已有的小程序源码目录",
                  help="解不开 4.x 加密包时的可靠入口: 直接对源码做 API/密钥/逻辑分析"),
        FieldSpec(name="cache_dir", label="微信缓存目录 (可选)", kind="path",
                  required=False, placeholder="如 ...\\Documents\\xwechat_files",
                  help="自动找不到时, 指到微信数据目录 (会递归找 .wxapkg)"),
    ],
    available=True, default_mode="chat", needs_target=False,
    tabs=STATIC_TABS, needs_browser=False, runnable=False,
    entry_hint="静态分析型任务: 创建即解包, 结果见 报告→小程序报告",
    pipeline=PIPELINE_MINIAPP, done_event="miniapp.analyzed", async_create=True,
), _create_miniapp)
