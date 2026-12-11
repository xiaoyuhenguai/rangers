"""Skill 库: frontmatter/分节/过滤/导入/删除。"""
from __future__ import annotations

from pathlib import Path

import pytest

from rangers.core import skills

SAMPLE = """---
name: sqli-basics
description: SQL 注入判定阶梯
agents: [injection]
tools: [http_request]
tags: [sqli]
---

# 概览

先找报错, 再做布尔。

## 布尔盲注

用 AND 1=1 / AND 1=2 对比长度。

## 时间盲注

用 sleep 观察延迟。
"""


@pytest.fixture()
def root(tmp_path, monkeypatch):
    target = tmp_path / "skills"
    monkeypatch.setattr(skills, "skills_root", lambda: target)
    return target


def test_save_list_get_and_sections(root):
    item = skills.save_skill("sqli-basics", SAMPLE)
    assert item["name"] == "sqli-basics" and item["agents"] == ["injection"]
    assert item["tools"] == ["http_request"]
    listed = skills.list_skills()
    assert len(listed) == 1 and listed[0]["id"] == "sqli-basics"

    full = skills.get_skill("sqli-basics")
    assert "布尔盲注" in full["body"]
    section = skills.read_skill("sqli-basics", "布尔盲注")
    assert "AND 1=1" in section["content"] and "时间盲注" not in section["content"]
    missing = skills.read_skill("sqli-basics", "不存在")
    assert missing["error"] == "section not found"
    assert "时间盲注" in missing["sections"]


def test_catalog_filters_by_agent_and_allowlist(root):
    skills.save_skill("sqli-basics", SAMPLE)
    skills.save_skill("general", "---\nname: general\ndescription: 通用\n---\n# 通用\n内容\n")
    assert {s["id"] for s in skills.catalog({"role": "injection"})} == {"sqli-basics", "general"}
    assert {s["id"] for s in skills.catalog({"role": "auth"})} == {"general"}
    assert {s["id"] for s in skills.catalog({"role": "injection", "skills": ["general"]})} == {"general"}
    assert "sqli-basics" in skills.menu_text({"role": "injection"})


def test_save_without_frontmatter_still_valid(root):
    item = skills.save_skill("plain", "# 用法\n\n直接执行。")
    assert item["description"].startswith("用法")
    saved = skills.get_skill("plain")
    assert saved["raw"].startswith("---") and "name: plain" in saved["raw"]


def test_invalid_and_delete(root):
    with pytest.raises(ValueError):
        skills.save_skill("Bad Id", SAMPLE)
    with pytest.raises(ValueError):
        skills.save_skill("empty", "   ")
    skills.save_skill("demo", SAMPLE)
    assert skills.delete_skill("demo") is True
    assert skills.get_skill("demo") is None
    assert skills.delete_skill("demo") is False
    assert skills.get_skill("bad id") is None


def test_import_path(root, tmp_path):
    source = tmp_path / "SKILL.md"
    source.write_text(SAMPLE, encoding="utf-8")
    item = skills.import_path(str(source))
    assert item["id"] == "sqli-basics" and item["name"] == "sqli-basics"
    assert skills.get_skill("sqli-basics") is not None
    with pytest.raises(ValueError):
        skills.import_path(str(tmp_path / "missing.md"))
