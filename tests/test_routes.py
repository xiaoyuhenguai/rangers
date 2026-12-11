"""路线账本: 按机理管理, 关闭必须写"试过什么、卡在哪"。"""
from __future__ import annotations

import pytest

from rangers.core import routes
from rangers.core.state import StateRepo


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    value.create_run("http://target.test/")
    yield value
    value.close()


def test_add_requires_mechanism(repo):
    assert routes.add(repo, "  ")["ok"] is False


def test_add_dedupes_by_mechanism(repo):
    first = routes.add(repo, "SQLi 报错注入", value="high", reachability="无 WAF 时可打")
    again = routes.add(repo, "SQLi 报错注入", value="medium")
    assert first["id"] == again["id"]
    assert routes.list_routes(repo)[0]["value"] == "medium"   # 更新而非新增
    assert routes.summary(repo)["total"] == 1


def test_close_requires_reason_and_status(repo):
    route = routes.add(repo, "文件上传绕白名单")
    assert routes.close(repo, route["id"], "")["ok"] is False
    assert routes.close(repo, route["id"], "试过 php5/phtml", status="active")["ok"] is False
    out = routes.close(repo, route["id"], "试过 php5/phtml/大小写, WAF 全拦", status="blocked")
    assert out["ok"] is True
    item = routes.list_routes(repo)[0]
    assert item["status"] == "blocked" and "WAF" in item["block_reason"]


def test_list_filters_and_orders_by_value(repo):
    routes.add(repo, "低价值路线", value="low")
    routes.add(repo, "高价值路线", value="high")
    items = routes.list_routes(repo, status="active")
    assert [i["value"] for i in items] == ["high", "low"]
