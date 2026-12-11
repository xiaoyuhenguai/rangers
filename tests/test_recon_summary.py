from __future__ import annotations

from rangers.core import dag
from rangers.graph.guards import recon_gate
from rangers.report.recon_summary import generate


def _seed(repo):
    repo.create_run("http://t.example.com")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.record_traffic(method="GET", url="http://t.example.com/", host="t.example.com",
                        path="/", status=200, trusted=1)
    repo.record_traffic(method="GET", url="http://t.example.com/search?q=1",
                        host="t.example.com", path="/search", status=200, trusted=1)
    repo.add_surface_node("route:t.example.com:GET:/", "route", method="GET",
                          url="http://t.example.com/", attrs={"path": "/"})
    repo.add_surface_node("route:t.example.com:GET:/admin", "route", method="GET",
                          url="http://t.example.com/admin", attrs={"path": "/admin"})
    repo.add_surface_node("route:t.example.com:GET:/api/users", "route", method="GET",
                          url=None, attrs={"path": "/api/users", "discovered_by": "js"})
    repo.add_surface_node("route:t.example.com:GET:/user", "route", method="GET",
                          url="http://t.example.com/user?id=1", attrs={"path": "/user"})
    repo.add_surface_node("param:t.example.com:GET:/search:q", "parameter",
                          url="http://t.example.com/search?q=1", attrs={"name": "q", "in": "query"})
    repo.add_surface_node("param:t.example.com:GET:/user:id", "parameter",
                          url="http://t.example.com/user?id=1", attrs={"name": "id", "in": "query"})
    repo.add_surface_node("tech:nginx:1.18.0", "technology",
                          attrs={"name": "nginx", "version": "1.18.0", "source": "wappalyzer",
                                 "confidence": 100})
    repo.add_blackboard("secret", "JS 硬编码敏感信息: aliyun-access-key-id @ http://t.example.com/app.js",
                        author="jsanalyze")
    repo.add_event("cve.hits", {"hits": [{
        "cve_id": "CVE-2021-23017", "severity": "high", "score": 7.7, "public_poc": True,
        "product": "nginx", "version": "1.18.0", "summary": "DNS resolver off-by-one",
    }]})
    for node in repo.list_surface_nodes(kind="route") + repo.list_surface_nodes(kind="parameter"):
        repo.set_coverage(node["id"], "untested")


def test_recon_summary_sections(repo, workspace):
    _seed(repo)
    out = generate(repo, workspace)
    assert out == workspace / "reports" / "recon-summary.md"
    text = out.read_text(encoding="utf-8")

    assert "# Recon Summary" in text
    assert "http://t.example.com" in text
    assert "## 目录与路由" in text
    assert "/admin" in text
    assert "## API 端点" in text
    assert "/api/users" in text
    assert "## 参数攻击点" in text
    assert "| q |" in text
    assert "## 技术指纹" in text
    assert "nginx" in text
    assert "## CVE 命中" in text
    assert "CVE-2021-23017" in text
    assert "## 敏感信息" in text
    assert "aliyun-access-key-id" in text
    assert "## 测试方向" in text
    assert "IDOR" in text
    assert "orphan" in text  # /api/users discovered by js with no traffic
    assert "## 覆盖统计" in text
    assert "untested" in text


def test_recon_gate_passes_after_generation(repo, workspace):
    _seed(repo)
    assert recon_gate(repo, workspace) is not None
    generate(repo, workspace)
    assert recon_gate(repo, workspace) is None


def test_recon_event_recorded(repo, workspace):
    _seed(repo)
    generate(repo, workspace)
    rows = repo.db.execute("SELECT payload_json FROM event WHERE kind='recon.summary'").fetchall()
    assert rows
    import json
    payload = json.loads(rows[-1]["payload_json"])
    assert payload["routes"] >= 4
    assert payload["params"] == 2
    assert payload["technologies"] == 1
