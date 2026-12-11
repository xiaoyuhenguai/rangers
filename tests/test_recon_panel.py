"""测绘面板 (recon 任务专属界面): 数据组装 + 端点 + 端口探测。全程离线。

真实渲染验证见 tools/verify_survey_panel.py (Playwright 真跑一次测绘 + 断言 DOM)。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from rangers.modules.recon import ui_data
from rangers.tools import ports as ports_tool

ASSETS = {
    "target": "example.com", "kind": "domain", "generated_at": "2026-09-12 22:00:00",
    "counts": {"domains": 1, "hosts": 3, "resolved": 2, "alive": 2, "high": 1},
    "domains": [{
        "domain": "example.com", "origins": ["根域名"],
        "aizhan": {"logged_in": True, "beian": {"icp": "浙ICP备15000000号-1", "nature": "企业",
                                                "name": "示例科技有限公司", "audit_date": "2020-01-01"},
                   "seo": {"baidu_weight": "3", "sogou_weight": "4", "domain_age": "8年"}},
        "whois": {"registrar": "阿里云", "registered": "2015年01月01日", "age": "8年",
                  "email": "abuse@example.com"},
    }],
    "assets": [
        {"host": "example.com", "domain": "example.com", "ip": "1.2.3.4", "sources": "根域名",
         "status": 200, "title": "示例官网", "server": "nginx", "techs": "nginx",
         "priority": "high", "reasons": ["暴露管理后台"]},
        {"host": "api.example.com", "domain": "example.com", "ip": "1.2.3.5",
         "sources": "crt.sh", "status": 200, "title": "API", "server": "openresty",
         "techs": "openresty", "priority": "medium", "reasons": ["存活"]},
    ],
    "same_ip": {"1.2.3.4": [{"domain": "neighbor.com", "title": "邻居", "br": "", "pr": ""}]},
    "secrets": [],
}

COMPANY = {
    "query": "示例科技有限公司",
    "matched": {"entName": "示例科技有限公司", "entid": "ABC", "entStatus": "在营"},
    "basic": {"entName": "示例科技有限公司", "uniscid": "91330100MA2XXXXX1A",
              "personName": "张三", "regConcat": "1000万元人民币", "esDate": "2015-06-01",
              "entStatus": "在营", "regOrg": "杭州市市场监督管理局", "yrEnpNum": "69"},
    "counts": {"companyBranchCount": 1},
    "dimensions": {
        "companyBranch": {"total": 1, "rows": [{"brName": "示例北京分公司", "brStatus": "在营",
                                                "brPrincipal": "李四"}]},
        "companyInvestDirect": {"total": 1, "rows": [{"entName": "示例投资有限公司",
                                                      "entStatus": "在营"}]},
        "shareHolderGs": {"total": 1, "rows": [{"shareholderName": "某控股集团",
                                                "shareholderTypeText": "机构股东",
                                                "investRatio": "70%"}]},
        "propertyIcp": {"total": 1, "rows": [{"hostname": "example.com",
                                              "icpnum": "浙ICP备15000000号-1",
                                              "webname": "示例官网", "shdate": "2020-01-01",
                                              "enttype": "企业"}]},
        "propertyCopyrightSoftware": {"total": 1, "rows": [{"sname": "示例管理软件",
                                                            "vnum": "V1.0",
                                                            "snum": "2020SR0001",
                                                            "rdate": "2020-02-02"}]},
        "propertyApp": {"total": 1, "rows": [{"appname": "示例APP",
                                              "downloadCountLevel": "百万级",
                                              "updateDateAndroid": "2023-01-01"}]},
        "propertyMiniprogram": {"total": 1, "rows": [{"name": "示例小程序", "cate": "工具"}]},
        "propertyPatent": {"total": 0, "rows": []},
    },
}


@pytest.fixture()
def survey_ws(tmp_path):
    ws = tmp_path / "ws"
    out = ws / "recon" / "example.com"
    out.mkdir(parents=True)
    (out / "assets.json").write_text(json.dumps(ASSETS, ensure_ascii=False), encoding="utf-8")
    (out / "company.json").write_text(json.dumps(COMPANY, ensure_ascii=False), encoding="utf-8")
    (out / "sources.json").write_text(json.dumps({
        "results": [{"source": "riskbird", "ok": True, "error": None,
                     "urls": [], "data": {"query": "示例科技有限公司"}},
                    {"source": "chinaz", "ok": False, "error": "HTTP 503", "urls": [], "data": {}}],
        "errors": ["站长之家(example.com): HTTP 503"]}, ensure_ascii=False), encoding="utf-8")
    (out / "ip-history.jsonl").write_text(
        json.dumps({"host": "example.com", "ip": "1.2.3.4", "seen_at": "2026-09-01",
                    "source": "根域名"}, ensure_ascii=False) + "\n"
        + json.dumps({"host": "example.com", "ip": "1.2.3.9", "seen_at": "2026-09-12",
                      "source": "根域名"}, ensure_ascii=False) + "\n", encoding="utf-8")
    return ws


def test_build_survey_cards_and_tabs(survey_ws):
    data = ui_data.build_survey(survey_ws)
    assert data["found"] is True and data["target"] == "example.com"

    # 四张卡片的标题与关键值
    cards = data["cards"]
    assert [cards[k]["title"] for k in ("site", "icp", "domain", "company")] == \
        ["网站信息", "备案信息", "域名信息", "企业信息"]
    site = dict((r[0], r[1]) for r in cards["site"]["rows"])
    assert site["网站域名"] == "example.com"
    assert "百度 (3)" in site["权重 PR"]
    icp = dict((r[0], r[1]) for r in cards["icp"]["rows"])
    assert icp["备案号"] == "浙ICP备15000000号-1" and icp["性质"] == "企业"
    dom = dict((r[0], r[1]) for r in cards["domain"]["rows"])
    assert dom["注册机构"] == "阿里云" and dom["服务类型"] == "nginx"
    comp = dict((r[0], r[1]) for r in cards["company"]["rows"])
    assert comp["法人代表"] == "张三" and "69 人" in comp["成立/参保"]

    # 标签 + 计数
    tabs = {t["key"]: t for t in data["tabs"]}
    assert tabs["icp"]["count"] == 1 and tabs["branch"]["count"] == 1
    assert tabs["invest"]["count"] == 1 and tabs["shareholder"]["count"] == 1
    assert tabs["copyright"]["count"] == 1 and tabs["app"]["count"] == 1
    assert tabs["miniapp"]["count"] == 1
    assert tabs["subdomain"]["count"] == 1          # 只有 api.example.com 算子域
    assert tabs["same_ip"]["count"] == 1
    assert tabs["history_ip"]["count"] == 2         # 真历史快照 (1.2.3.4 + 1.2.3.9)
    assert tabs["port"]["count"] == 0

    # 表格列名与图里一致
    assert data["columns"]["icp"] == ["序号", "备案号", "网站域名", "网站名称", "性质",
                                      "主体名称", "审核时间"]
    row = data["tables"]["icp"][0]
    assert row[1] == "浙ICP备15000000号-1" and row[2] == "example.com" and row[5] == "示例科技有限公司"
    assert data["tables"]["subdomain"][0][1] == "api.example.com"
    assert data["tables"]["branch"][0][1] == "示例北京分公司"
    assert data["tables"]["copyright"][0][1] == "示例管理软件"
    assert data["tables"]["history_ip"][1][2] == "1.2.3.9"

    # 数据源状态如实透出 (含失败)
    names = {s["name"]: s for s in data["sources"]}
    assert names["riskbird"]["ok"] is True and names["chinaz"]["ok"] is False
    assert data["source_errors"] == ["站长之家(example.com): HTTP 503"]


def test_build_survey_without_artifacts(tmp_path):
    data = ui_data.build_survey(tmp_path / "ws")
    assert data["found"] is False and data["targets"] == [] and data["tabs"] == []


def test_build_survey_ports_table(survey_ws):
    out = survey_ws / "recon" / "example.com"
    (out / "ports.json").write_text(json.dumps({"ports": [
        {"host": "example.com", "ip": "1.2.3.4", "port": 443, "service": "https", "banner": ""},
        {"host": "example.com", "ip": "1.2.3.4", "port": 22, "service": "ssh",
         "banner": "SSH-2.0-OpenSSH_8.0"}]}, ensure_ascii=False), encoding="utf-8")
    data = ui_data.build_survey(survey_ws)
    tabs = {t["key"]: t for t in data["tabs"]}
    assert tabs["port"]["count"] == 2
    assert data["tables"]["port"][1][3] == "22" and data["tables"]["port"][1][4] == "ssh"


def test_ui_data_picks_requested_target(tmp_path):
    ws = tmp_path / "ws"
    for name in ("a.com", "b.com"):
        out = ws / "recon" / name
        out.mkdir(parents=True)
        (out / "assets.json").write_text(json.dumps({"target": name, "domains": [],
                                                     "assets": [], "counts": {}}), encoding="utf-8")
    assert ui_data.find_targets(ws) == ["a.com", "b.com"]
    assert ui_data.build_survey(ws, "b.com")["target"] == "b.com"
    assert ui_data.build_survey(ws)["target"] == "a.com"       # 默认第一个


# ---- 端口探测 (mock socket, 不真连) ----

def test_ports_probe_and_banner(monkeypatch):
    class _FakeSock:
        def __init__(self, banner=b""):
            self._banner = banner

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def settimeout(self, *_a):
            pass

        def recv(self, _n):
            return self._banner

    def fake_connect(addr, timeout=None):
        host, port = addr
        if port == 22:
            return _FakeSock(b"SSH-2.0-OpenSSH_8.9\r\n")
        if port == 443:
            return _FakeSock(b"")
        raise ConnectionRefusedError("closed")

    monkeypatch.setattr(ports_tool.socket, "create_connection", fake_connect)
    row = ports_tool.probe_port("example.com", "1.2.3.4", 22)
    assert row["service"] == "ssh" and "OpenSSH" in row["banner"]
    assert ports_tool.probe_port("example.com", "1.2.3.4", 443)["service"] == "https"
    assert ports_tool.probe_port("example.com", "1.2.3.4", 3306) is None

    found = ports_tool.scan([("example.com", "1.2.3.4")], ports={22: "ssh", 443: "https",
                                                                 3306: "mysql"})
    assert [r["port"] for r in found] == [22, 443]


def test_ports_scan_workspace_writes_json(tmp_path, monkeypatch):
    monkeypatch.setattr(ports_tool, "scan", lambda hosts, **kw: [
        {"host": "a.com", "ip": "1.1.1.1", "port": 80, "service": "http", "banner": ""}])
    doc = ports_tool.scan_workspace_hosts([("a.com", "1.1.1.1")], tmp_path)
    assert doc["open"] == 1
    assert (tmp_path / "ports.json").is_file()
    assert ports_tool.load_ports(tmp_path)[0]["port"] == 80


# ---- 端点 ----

def test_recon_panel_endpoint(env_survey):
    client, ws = env_survey
    data = client.get(f"/api/tasks/{ws}/survey").json()
    assert data["found"] is True
    assert data["cookie_state"]["aizhan"]["configured"] in (True, False)
    assert "running" in data

    csv_res = client.get(f"/api/tasks/{ws}/survey/export?tab=icp").json()
    assert csv_res["name"].endswith("-icp.csv")
    assert csv_res["content"].splitlines()[0].startswith("序号,备案号,网站域名")

    assert client.get(f"/api/tasks/{ws}/survey/export").status_code in (200, 404)


def test_requery_endpoint_validates_and_starts(env_survey, monkeypatch):
    import rangers.modules.recon.service as recon_service

    client, ws = env_survey
    assert client.post(f"/api/tasks/{ws}/survey/requery", json={"target": " "}).status_code == 400

    calls: dict = {}

    def fake_run(targets, out_base, **kw):
        calls["targets"] = targets
        calls["kwargs"] = kw
        return [{"target": targets[0], "kind": "domain", "out_dir": str(out_base),
                 "counts": {"domains": 1, "hosts": 1, "resolved": 1, "alive": 1, "high": 0,
                            "medium": 0, "same_ip_sites": 0, "open_ports": 0},
                 "source_errors": []}]

    monkeypatch.setattr(recon_service, "run_recon", fake_run)
    res = client.post(f"/api/tasks/{ws}/survey/requery", json={
        "target": "example.com", "holding_subsidiary": True, "port_scan": True}).json()
    assert res["ok"] is True and res["flags"]["depth"] == 1 and res["flags"]["port_scan"] is True
    for _ in range(50):                      # 后台线程跑完
        if calls.get("targets"):
            break
        import time as _t

        _t.sleep(0.1)
    assert calls["targets"] == ["example.com"] and calls["kwargs"]["port_scan"] is True


def test_sources_cookie_endpoints(env_survey, tmp_path, monkeypatch):
    from rangers.desktop import server as srv

    client, _ws = env_survey
    cfg_file = tmp_path / "rangers.toml"
    cfg_file.write_text("[llm]\napi_key = \"x\"\n\n[sources.aizhan]\ncookie = \"old\"\n",
                        encoding="utf-8")
    monkeypatch.setattr(srv, "find_config_file", lambda *a, **kw: cfg_file)

    listing = client.get("/api/settings/sources").json()
    assert set(listing["sources"]) == {"aizhan", "chinaz", "riskbird"}

    saved = client.post("/api/settings/sources", json={"name": "chinaz", "cookie": "cz=1"}).json()
    assert saved["ok"] is True
    text = cfg_file.read_text(encoding="utf-8")
    assert '[sources.chinaz]' in text and 'cookie = "cz=1"' in text
    assert 'api_key = "x"' in text and '[sources.aizhan]' in text      # 其它内容保留

    assert client.post("/api/settings/sources",
                       json={"name": "nope", "cookie": "x"}).status_code == 400


def test_sources_test_endpoint(env_survey, monkeypatch):
    """「配置 Cookie」的检测端点: 返回结构 + 传入 cookie 优先 (保存前先测)。"""
    from rangers.tools import sources as sources_tool

    calls: list[str] = []

    def fake_check(cookie, **kw):
        calls.append(cookie)
        return {"source": "aizhan", "ok": True, "logged_in": True, "latency_ms": 12,
                "detail": "登录有效"}

    fake_module = type("M", (), {"check": staticmethod(fake_check)})
    monkeypatch.setattr(sources_tool, "__getattr__", lambda name: fake_module)

    client, _ws = env_survey
    res = client.post("/api/settings/sources/test", json={"name": "aizhan"}).json()
    assert res["ok"] is True and res["detail"] == "登录有效" and res["checked_at"]
    client.post("/api/settings/sources/test",
                json={"name": "aizhan", "cookie": "PHPSESSID=inline"})
    assert calls[-1] == "PHPSESSID=inline"
    assert client.post("/api/settings/sources/test", json={"name": "nope"}).status_code == 400


def test_source_cookie_upsert_handles_inline_comment():
    """段头带行尾注释时必须替换而不是追加 (否则 TOML 报同名表重复, 配置直接读不出来)。"""
    import tomllib

    from rangers.desktop.server import _upsert_source_cookie

    sample = ('[llm]\napi_key = "x"\n\n'
              '[sources.aizhan]      # 爱站: 备案信息 / SEO\n'
              'cookie = "old"\n\n[ext]\nnmap = "nmap"\n')
    out = _upsert_source_cookie(sample, "aizhan", "NEW")
    assert out.count("[sources.aizhan]") == 1
    data = tomllib.loads(out)                 # 必须仍然可解析
    assert data["sources"]["aizhan"]["cookie"] == "NEW"
    assert data["llm"]["api_key"] == "x" and data["ext"]["nmap"] == "nmap"
    assert "# 爱站: 备案信息 / SEO" in out     # 注释保留
    assert _upsert_source_cookie(out, "aizhan", "NEW") == out      # 幂等


def test_source_cookie_upsert_heals_duplicate_sections():
    """历史上被写坏的文件 (重复段) 保存时自愈: 只留第一次出现的段。"""
    import tomllib

    from rangers.desktop.server import _upsert_source_cookie

    broken = ('[llm]\napi_key = "x"\n\n[sources.aizhan]\ncookie = "old"\n\n'
              '[sources.aizhan]\ncookie = "dup"\n\n[ext]\nnmap = "nmap"\n')
    with pytest.raises(tomllib.TOMLDecodeError):
        tomllib.loads(broken)                  # 坏文件确实解析失败
    fixed = _upsert_source_cookie(broken, "chinaz", "cz=1")
    data = tomllib.loads(fixed)
    assert fixed.count("[sources.aizhan]") == 1
    assert data["sources"]["aizhan"]["cookie"] == "old"     # 保留第一次出现
    assert data["sources"]["chinaz"]["cookie"] == "cz=1"
    assert data["ext"]["nmap"] == "nmap"


def test_source_cookie_save_validates_and_backs_up(tmp_path, monkeypatch):
    """保存端点: 写入前校验可解析 + 生成 .bak 备份; 破坏性内容不落盘。"""
    import tomllib

    from fastapi.testclient import TestClient

    from rangers.desktop import server as srv

    cfg_file = tmp_path / "rangers.toml"
    cfg_file.write_text('[llm]\napi_key = "x"\n\n[sources.aizhan]  # 注释\ncookie = "old"\n',
                        encoding="utf-8")
    monkeypatch.setattr(srv, "find_config_file", lambda *a, **kw: cfg_file)
    monkeypatch.setattr(srv, "_apply_path_config", lambda: None)
    client = TestClient(srv.create_desktop_app())

    res = client.post("/api/settings/sources", json={"name": "aizhan", "cookie": "fresh=1"})
    assert res.status_code == 200
    data = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    assert data["sources"]["aizhan"]["cookie"] == "fresh=1"
    assert (tmp_path / "rangers.toml.bak").is_file()


def test_sample_config_upsert_is_idempotent():
    """用仓库里的模板做幂等: 三个源原值重存后内容不变且可解析。"""
    import tomllib
    from pathlib import Path

    from rangers.desktop.server import _upsert_source_cookie

    root = Path(__file__).resolve().parent.parent
    original = (root / "rangers.example.toml").read_text(encoding="utf-8")
    text = original
    for name in ("aizhan", "chinaz", "riskbird"):
        text = _upsert_source_cookie(text, name, "" if name != "aizhan" else "c=1")
    assert tomllib.loads(text)["sources"]["aizhan"]["cookie"] == "c=1"
    # 第二次用同值保存必须完全一致 (不重复追加段/不丢内容)
    again = _upsert_source_cookie(text, "aizhan", "c=1")
    assert again == text
    assert tomllib.loads(again)["sources"]["chinaz"]["cookie"] == ""


@pytest.fixture()
def env_survey(tmp_path, monkeypatch):
    """隔离的 desktop app + 一个带真实产物的 recon 任务工作区。"""
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from rangers.desktop import server as srv

    monkeypatch.setattr(srv, "DEFAULT_PROJECT_ROOT", tmp_path / "projects")
    monkeypatch.setattr(srv, "TEMP_ROOT", tmp_path / "projects" / ".temp")
    monkeypatch.setattr(srv, "registry_path", lambda: tmp_path / "desktop.json")
    monkeypatch.setattr(srv, "_apply_path_config", lambda: None)

    ws = tmp_path / "ws-task"
    (ws / "reports").mkdir(parents=True)
    from rangers.core.paths import DB_NAME
    from rangers.core.state import StateRepo
    from rangers.desktop.task_types import write_task_meta

    repo = StateRepo(ws / DB_NAME)
    repo.create_run("recon://demo")
    repo.close()
    write_task_meta(ws, "recon")
    out = ws / "recon" / "example.com"
    out.mkdir(parents=True)
    (out / "assets.json").write_text(json.dumps(ASSETS, ensure_ascii=False), encoding="utf-8")
    (out / "company.json").write_text(json.dumps(COMPANY, ensure_ascii=False), encoding="utf-8")
    (ws / "reports" / "assets.csv").write_text("host,domain\nexample.com,example.com\n",
                                              encoding="utf-8")

    client = TestClient(srv.create_desktop_app())
    return client, ws
