"""MCP 存储: 校验/合并/删除。"""
from __future__ import annotations

from pathlib import Path

import pytest

from rangers.config import RangersConfig
from rangers.core import mcp_store


@pytest.fixture()
def store(tmp_path, monkeypatch):
    path = tmp_path / "mcp.json"
    monkeypatch.setattr(mcp_store, "store_path", lambda: path)
    return path


def test_validate_and_crud(store):
    with pytest.raises(ValueError):
        mcp_store.clean({"name": "bad name", "command": "x"})
    with pytest.raises(ValueError):
        mcp_store.clean({"name": "x", "command": "x", "url": "http://x"})
    with pytest.raises(ValueError):
        mcp_store.clean({"name": "x"})
    with pytest.raises(ValueError):
        mcp_store.clean({"name": "x", "url": "ftp://x"})

    row = mcp_store.save({"name": "browser", "url": "http://127.0.0.1:8931/mcp",
                          "timeout": 30, "allow_tools": ["navigate"]})
    assert row["timeout"] == 30 and row["allow_tools"] == ["navigate"]
    assert mcp_store.get_stored("browser")["url"] == "http://127.0.0.1:8931/mcp"
    assert mcp_store.stored_names() == {"browser"}
    assert mcp_store.delete("browser") is True and mcp_store.delete("browser") is False


def test_merge_overrides_config(store):
    cfg = RangersConfig(mcp_servers=[
        {"name": "browser", "command": "old", "enabled": True},
        {"name": "keep", "url": "http://keep/mcp", "enabled": True},
    ])
    mcp_store.save({"name": "browser", "url": "http://new/mcp", "enabled": False})
    mcp_store.save({"name": "extra", "command": "new-cmd"})
    merged = mcp_store.merge_into(cfg)
    by_name = {s.name: s for s in merged.mcp_servers}
    assert by_name["browser"].url == "http://new/mcp" and by_name["browser"].enabled is False
    assert by_name["keep"].url == "http://keep/mcp"
    assert by_name["extra"].command == "new-cmd"
    assert len(merged.mcp_servers) == 3
