"""知识包可装卸: 禁用后从菜单/读取/门禁清单里同时消失。"""
from __future__ import annotations

from rangers.core import knowledge as K
from rangers.core import knowledge_packs as kp


def test_pack_of():
    assert kp.pack_of("knowledge/01-sql-injection.md") == "knowledge"
    assert kp.pack_of("methodology/api-authz.md") == "methodology"
    assert kp.pack_of("agent-p0-implementation.md") == "core"


def test_disable_pack_hides_sources_menu_and_blocks_read(tmp_path, monkeypatch):
    """禁用一个包 → 菜单/读取/门禁清单同时消失(不依赖仓库里是否装了私有知识)。"""
    from rangers.core import knowledge as K
    from rangers.core import knowledge_packs as kp

    user = tmp_path / "kb"
    (user / "knowledge").mkdir(parents=True)
    (user / "knowledge" / "01-x.md").write_text("# X\n\n## a\n\n正文\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    monkeypatch.setattr(kp, "store_path", lambda: tmp_path / "knowledge.json")
    monkeypatch.setitem(K.ROLE_SOURCES, "demo-agent", ("knowledge/01-x.md",))

    before = K.role_sources_for("demo-agent")
    assert "knowledge/01-x.md" in before

    kp.set_enabled("knowledge", False)
    after = K.role_sources_for("demo-agent")
    assert after == ()
    assert "01-x.md" not in K.knowledge_menu("demo-agent")
    try:
        K.read_role_knowledge("demo-agent", "knowledge/01-x.md")
    except ValueError:
        pass
    else:                                   # pragma: no cover
        raise AssertionError("禁用后不应还能读该来源")

    kp.set_enabled("knowledge", True)
    assert "knowledge/01-x.md" in K.knowledge_menu("demo-agent")
    assert K.read_role_knowledge("demo-agent", "knowledge/01-x.md")["level"] == "tree"


def test_list_packs_reads_references():
    packs = {p["id"]: p for p in kp.list_packs()}
    assert "methodology" in packs and packs["methodology"]["files"] > 0
    assert all("enabled" in p for p in packs.values())


def test_user_knowledge_dir_takes_priority(tmp_path, monkeypatch):
    """用户自备知识(不进仓库)优先于内置; 缺失的来源不算"必读", 不会卡住门禁。"""
    from rangers.core import knowledge as K

    user = tmp_path / "kb"
    (user / "knowledge").mkdir(parents=True)
    (user / "knowledge" / "01-sql-injection.md").write_text("# 私有版\n\npayload 细节\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))

    path = K._source_path("knowledge/01-sql-injection.md")
    assert str(path).startswith(str(user))          # 用户目录优先
    assert "payload 细节" in K._read_raw("knowledge/01-sql-injection.md")

    # 整包没装 → 跳过(开源版也能 ready); 包装了但文件缺失 → 保留(让它报错, 见 test_missing_source_fails_loudly)
    monkeypatch.setitem(K.ROLE_SOURCES, "demo-agent",
                        ("knowledge/01-sql-injection.md", "missing-pack/x.md"))
    required = K.role_sources_for("demo-agent")
    assert "knowledge/01-sql-injection.md" in required
    assert "missing-pack/x.md" not in required

    monkeypatch.delenv("RANGERS_KNOWLEDGE_DIR")
    try:
        fallback = K._source_path("knowledge/01-sql-injection.md")
    except ValueError:
        fallback = None       # 内置没有这份语料(开源版) → 报错就是正确行为
    assert fallback is None or not str(fallback).startswith(str(user))


def test_list_packs_marks_origin(tmp_path, monkeypatch):
    from rangers.core import knowledge_packs as kp

    user = tmp_path / "kb"
    (user / "my-pack").mkdir(parents=True)
    (user / "my-pack" / "a.md").write_text("# a\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    monkeypatch.setattr(kp, "store_path", lambda: tmp_path / "knowledge.json")

    packs = {p["id"]: p for p in kp.list_packs()}
    assert packs["my-pack"]["origin"] == "user"
    assert packs["my-pack"]["files"] == 1
    assert any(p["origin"] == "builtin" for p in packs.values())


def test_user_knowledge_dir_takes_priority(tmp_path, monkeypatch):
    """用户自备知识(不进仓库)优先于内置; 缺失的来源不算"必读", 不会卡住门禁。"""
    from rangers.core import knowledge as K

    user = tmp_path / "kb"
    (user / "knowledge").mkdir(parents=True)
    (user / "knowledge" / "01-sql-injection.md").write_text("# 私有版\n\npayload 细节\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))

    path = K._source_path("knowledge/01-sql-injection.md")
    assert str(path).startswith(str(user))          # 用户目录优先
    assert "payload 细节" in K._read_raw("knowledge/01-sql-injection.md")

    # 整包没装 → 跳过(开源版也能 ready); 包装了但文件缺失 → 保留(让它报错, 见 test_missing_source_fails_loudly)
    monkeypatch.setitem(K.ROLE_SOURCES, "demo-agent",
                        ("knowledge/01-sql-injection.md", "missing-pack/x.md"))
    required = K.role_sources_for("demo-agent")
    assert "knowledge/01-sql-injection.md" in required
    assert "missing-pack/x.md" not in required

    monkeypatch.delenv("RANGERS_KNOWLEDGE_DIR")
    try:
        fallback = K._source_path("knowledge/01-sql-injection.md")
    except ValueError:
        fallback = None       # 内置没有这份语料(开源版) → 报错就是正确行为
    assert fallback is None or not str(fallback).startswith(str(user))


def test_list_packs_marks_origin(tmp_path, monkeypatch):
    from rangers.core import knowledge_packs as kp

    user = tmp_path / "kb"
    (user / "my-pack").mkdir(parents=True)
    (user / "my-pack" / "a.md").write_text("# a\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    monkeypatch.setattr(kp, "store_path", lambda: tmp_path / "knowledge.json")

    packs = {p["id"]: p for p in kp.list_packs()}
    assert packs["my-pack"]["origin"] == "user"
    assert packs["my-pack"]["files"] == 1
    assert any(p["origin"] == "builtin" for p in packs.values())


def test_records_dir_prefers_user_copy(tmp_path, monkeypatch):
    """结构化规则搬到用户目录后仍能读到(否则会静默少测)。"""
    from rangers.core import knowledge as K

    user = tmp_path / "kb"
    (user / "knowledge-records").mkdir(parents=True)
    (user / "knowledge-records" / "r1.json").write_text('{"id":"r1"}', encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    assert K.records_dir() == user / "knowledge-records"
    assert [p.name for p in K.records_dir().glob("*.json")] == ["r1.json"]


def test_agent_knowledge_packs_attach_to_role(tmp_path, monkeypatch):
    """知识包挂在 Agent 上(编辑界面勾选), 不靠包自己声明给谁用。"""
    from rangers.core import agents as A
    from rangers.core import knowledge as K
    from rangers.core import knowledge_packs as kp

    user = tmp_path / "kb"
    pack = user / "web-injection"
    pack.mkdir(parents=True)
    (pack / "sqli.md").write_text("# SQLi\n\n## 布尔盲注\n\n用对照响应判断真假。\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    monkeypatch.setattr(kp, "store_path", lambda: tmp_path / "knowledge.json")
    monkeypatch.setattr(A, "store_path", lambda: tmp_path / "agents.json")

    out = A.set_agent_knowledge("injection-agent", ["web-injection"])
    assert out["knowledge_packs"] == ["web-injection"]
    assert "web-injection/sqli.md" in K.role_sources_for("injection-agent")   # 这个角色有
    assert "web-injection/sqli.md" not in K.role_sources_for("file-agent")    # 别的角色没有
    assert "web-injection/sqli.md" not in K.required_sources_for("injection-agent")  # 默认不强制

    # 内置角色也能挂(写 overrides, 不改内置定义)
    assert A.agent_for_role("injection-agent")["knowledge_packs"] == ["web-injection"]


def test_agent_knowledge_required_joins_gate(tmp_path, monkeypatch):
    from rangers.core import agents as A
    from rangers.core import knowledge as K
    from rangers.core import knowledge_packs as kp

    user = tmp_path / "kb"
    pack = user / "mandatory"
    pack.mkdir(parents=True)
    (pack / "a.md").write_text("# A\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    monkeypatch.setattr(kp, "store_path", lambda: tmp_path / "knowledge.json")
    monkeypatch.setattr(A, "store_path", lambda: tmp_path / "agents.json")

    A.set_agent_knowledge("auth-agent", ["mandatory"], required=True)
    assert "mandatory/a.md" in K.required_sources_for("auth-agent")
    assert not K.is_role_ready(_repo(tmp_path), "auth-agent")     # 没读就不 ready


def _repo(tmp_path):
    from rangers.core.paths import DB_NAME
    from rangers.core.state import StateRepo
    plugin = getattr(_repo, "_cached", None)
    if plugin is None:
        plugin = StateRepo(tmp_path / "state.sqlite")
        _repo._cached = plugin
    return plugin


def test_knowledge_search_returns_snippets_not_fulltext(tmp_path, monkeypatch):
    """搜索只回命中片段(省 token), 并给出去读哪一节。"""
    from rangers.core import knowledge as K

    user = tmp_path / "kb"
    pack = user / "demo"
    pack.mkdir(parents=True)
    (pack / "waf.md").write_text(
        "# WAF\n\n## 编码绕过\n\n" + "填充行, 与查询无关。\n" * 200 +
        "\n## 分块传输\n\n用 zzchunkbound 混淆边界。\n", encoding="utf-8")
    monkeypatch.setenv("RANGERS_KNOWLEDGE_DIR", str(user))
    monkeypatch.setattr("rangers.core.agents.store_path", lambda: tmp_path / "agents.json")
    from rangers.core import agents as A
    A.set_agent_knowledge("injection-agent", ["demo"])

    result = K.search_knowledge("zzchunkbound", role="injection-agent", limit=3)
    assert result["matched"] >= 1
    hit = result["hits"][0]
    assert hit["source"] == "demo/waf.md"
    assert "分块传输" in hit["section"]
    assert len(hit["snippet"]) <= 260            # 只回片段, 不回全文
    empty = K.search_knowledge("绝对不存在的关键词zzz", role="injection-agent")
    assert empty["matched"] == 0
