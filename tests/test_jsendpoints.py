"""JS 端点提取: 模板参数、结构化路由、baseURL、方法归属。"""
from __future__ import annotations

from rangers.core.jsendpoints import extract_endpoints


def paths(js: str) -> list[str]:
    return [item["path"] for item in extract_endpoints(js)]


def test_template_params_are_normalized():
    assert paths('var u = "/api/order/${orderId}/detail";') == ["/api/order/:orderId/detail"]
    assert paths('var u = "/api/order/{orderId}";') == ["/api/order/:orderId"]


def test_structured_route_objects_are_picked_up():
    js = 'var cfg = { url: "/admin/system/user/list", method: "POST" };'
    items = extract_endpoints(js)
    assert items[0]["path"] == "/admin/system/user/list"
    assert items[0]["method"] == "POST"


def test_axios_method_is_attributed():
    items = extract_endpoints('axios.delete("/api/comment/1");')
    assert items == [{"path": "/api/comment/1", "method": "DELETE"}]


def test_base_url_merges_only_root_relative_paths():
    js = '''
    const baseURL = "/prod-api";
    var a = "/user/profile";
    var b = "/api/user/list";
    '''
    got = paths(js)
    assert "/prod-api/user/profile" in got      # 裸路径补上 base
    assert "/api/user/list" in got
    assert "/prod-api/api/user/list" not in got  # 已经是 API 根, 不再加 base


def test_static_and_page_routes_are_ignored():
    js = '''
    var a = "/static/logo.png";
    var b = "/pages/index/index";
    var c = "/api/user/list";
    '''
    assert paths(js) == ["/api/user/list"]


def test_query_string_is_stripped_and_deduped():
    js = 'fetch("/api/user/list?page=1"); fetch("/api/user/list?page=2");'
    assert paths(js) == ["/api/user/list"]


def test_concatenated_paths_are_joined():
    """"/api/users/"+id+"/roles" 这种拼接路径要合并成 :id, 不能只剩前缀。"""
    js = 'var f=function(e){return dt("/api/authc/users/"+e+"/authority")}'
    got = paths(js)
    assert got == ["/api/authc/users/:id/authority"]
    assert "/api/authc/users/" not in got      # 前缀不是路由, 不该登记


def test_concatenation_without_suffix():
    js = 'var f=function(e){return get("/api/order/"+e)}'
    assert paths(js) == ["/api/order/:id"]
