from urllib.parse import urlparse

from rangers.config import RangersConfig
from rangers.core.scope import ScopeGuard
from rangers.tools.crawler import crawl, fetch_robots_sitemaps, fetch_sitemap
from rangers.tools.http_client import build_client


def _setup(repo, target):
    p = urlparse(target)
    repo.add_scope_origin(p.scheme, p.hostname, p.port)


def test_crawl_discovers_and_records(repo, workspace, target_server):
    _setup(repo, target_server)
    cfg = RangersConfig()
    guard = ScopeGuard(repo)
    client = build_client(cfg)
    result = crawl(repo, workspace, cfg, target_server, max_pages=20, max_depth=2,
                   guard=guard, client=client)
    client.close()

    assert result.visited >= 4
    assert result.errors == 0
    assert repo.count_traffic(trusted=True) >= 4

    routes = {n["id"] for n in repo.list_surface_nodes(kind="route")}
    host = urlparse(target_server).hostname
    assert f"route:{host}:GET:/" in routes
    assert f"route:{host}:GET:/about" in routes

    params = {n["id"] for n in repo.list_surface_nodes(kind="parameter")}
    assert any("username" in p for p in params)
    assert any(":q" in p for p in params)

    files = [n for n in repo.list_surface_nodes(kind="file")]
    assert any("app.js" in (n["url"] or "") for n in files)

    assert any(n["id"].endswith("POST:/login") for n in repo.list_surface_nodes(kind="route"))


def test_crawl_blocked_out_of_scope(repo, workspace, target_server):
    cfg = RangersConfig()
    result = crawl(repo, workspace, cfg, target_server, max_pages=5, max_depth=1)
    assert result.visited == 0
    assert result.blocked >= 1


def test_robots_sitemap(repo, workspace, target_server):
    _setup(repo, target_server)
    cfg = RangersConfig()
    guard = ScopeGuard(repo)
    sitemaps = fetch_robots_sitemaps(repo, workspace, cfg, target_server, guard=guard)
    assert len(sitemaps) == 1
    urls = fetch_sitemap(repo, workspace, cfg, sitemaps[0], guard=guard)
    assert any("/user?id=1" in u for u in urls)
