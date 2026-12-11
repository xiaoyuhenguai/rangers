"""声明式适用面过滤接入 planner/plan_add (§6.1)。

三件事:
1. **判定正确**: `detections.applicable` 按 `min_surface`/`param_kinds` 判定, 无定义的
   类一律不拦 (既有类不受影响);
2. **plan_add 真的拦**: 声明了适用面的类落到不匹配的攻击点上必须被拒, 且**不落库**;
   落到匹配的攻击点上正常加入;
3. **校验器点名噪音**: 未知 param_kinds / min_surface 必须被报出。
"""
from __future__ import annotations

import json
import textwrap

import pytest

from rangers.agent_chat.workflow import make_workflow_tools
from rangers.config import RangersConfig
from rangers.core import detections as D
from rangers.core.state import StateRepo


def _node(node_id, kind, attrs):
    return {"id": node_id, "kind": kind, "attrs_json": json.dumps(attrs)}


# ---- 1. applicable 判定 ------------------------------------------------------

def test_applicable_requires_parameter_surface():
    route = _node("route:app:/upload", "route", {"path": "/upload"})
    assert D.applicable("ssrf", route) is not None
    assert D.applicable("upload", route) is not None


def test_applicable_filters_by_param_kind():
    query = _node("param:app:/search:q", "parameter", {"name": "q", "in": "query"})
    form = _node("param:app:/upload:file", "parameter", {"name": "file", "in": "form"})
    cookie = _node("param:app:/x:c", "parameter", {"name": "c", "in": "cookie"})
    assert D.applicable("ssrf", query) is None        # ssrf: query/form/json
    assert D.applicable("ssrf", cookie) is not None
    assert D.applicable("upload", form) is None       # upload: form/json
    assert D.applicable("upload", query) is not None


def test_applicable_is_noop_for_undeclared_classes():
    route = _node("route:app:/", "route", {"path": "/"})
    assert D.applicable("sqli", route) is None
    assert D.applicable("xss", route) is None


# ---- 2. plan_add 接线 --------------------------------------------------------

@pytest.fixture
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    yield value
    value.close()


def _tools(repo, ws):
    return {t.name: t for t in make_workflow_tools(repo, ws, RangersConfig())}


def test_plan_add_blocks_declared_class_on_inapplicable_surface(repo, tmp_path):
    repo.add_surface_node("route:app:/upload", "route", method="POST",
                          url="http://t/upload", attrs={"path": "/upload"})
    out = json.loads(_tools(repo, tmp_path)["plan_add"].invoke(
        {"node_id": "route:app:/upload", "vuln_class": "upload",
         "techniques": ["content-type"]}))
    assert out.get("blocked") is True
    assert "min_surface" in out["reason"]
    assert repo.get_plan_item("route:app:/upload#upload") is None


def test_plan_add_allows_declared_class_on_matching_param(repo, tmp_path):
    repo.add_surface_node("param:app:POST:/upload:file", "parameter", method="POST",
                          url="http://t/upload", attrs={"name": "file", "in": "form"})
    out = json.loads(_tools(repo, tmp_path)["plan_add"].invoke(
        {"node_id": "param:app:POST:/upload:file", "vuln_class": "upload",
         "techniques": ["content-type"]}))
    assert out.get("ok") is True
    assert repo.get_plan_item("param:app:POST:/upload:file#upload") is not None


# ---- 3. 校验器: applicable 噪音必须被点名 ------------------------------------

def _write(tmp_path, name, body):
    directory = tmp_path / "det"
    directory.mkdir(exist_ok=True)
    (directory / f"{name}.toml").write_text(textwrap.dedent(body), encoding="utf-8")
    return directory


def test_validator_flags_unknown_param_kind(tmp_path):
    directory = _write(tmp_path, "ssrf", """
        [detection]
        class = "ssrf"
        name = "x"
        [detection.applicable]
        param_kinds = ["quantum"]
        min_surface = "blackhole"
        [[detection.depths]]
        id = "probe"
        payloads = ["x"]
    """)
    codes = {e["code"] for e in D.validate_detections(directory)}
    assert "applicable-param-kinds-unknown" in codes
    assert "applicable-min-surface" in codes


def test_shipped_applicable_blocks_validate():
    assert D.validate_detections() == []