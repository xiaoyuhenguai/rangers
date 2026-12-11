"""跨工作区经验库: 写入有门槛、召回有上限、被反证会归档。

这里守的是两条线:
- 不炸上下文: 常驻只注入 top-3 (每条 ≤100 字), 其余靠 experience_search 按需查;
- 不越用越蠢: 有 hits/misses, 被反证两次自动归档。
"""
from __future__ import annotations

import json
import time

import pytest

from rangers.core import experience as exp
from rangers.core.state import StateRepo


@pytest.fixture(autouse=True)
def temp_store(tmp_path, monkeypatch):
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "home"))
    yield


@pytest.fixture()
def repo(tmp_path):
    value = StateRepo(tmp_path / "s.sqlite")
    value.create_run("http://target.test/", platform="web")
    yield value
    value.close()


def test_add_requires_evidence_and_dedupes():
    bad = exp.add("某产品 v1", "默认口令在 /admin", evidence=[])
    assert bad["ok"] is False and "证据" in bad["error"]

    first = exp.add("某产品 v1 + WAF 按 payload 断流", "注入类别硬试, 直接申请免测",
                    tags=["waf", "sqli"], evidence=["t-abc"])
    assert first["ok"] and first.get("duplicate") is not True

    again = exp.add("某产品 v1 + WAF 按 payload 断流", "注入类别硬试, 直接申请免测",
                    evidence=["t-def"])
    assert again["ok"] and again["duplicate"] is True
    assert again["id"] == first["id"]
    assert exp.stats()["total"] == 1


def test_search_matches_chinese_substring_and_tags():
    exp.add("北京中庆 智能研修平台 v3.0.2", "site/list 的 base64+反转只是编码", tags=["php"], evidence=["t1"])
    exp.add("nginx 反代 + Spring Boot", "actuator 被拦不代表不存在", tags=["java"], evidence=["t2"])

    hit = exp.search("智能研修")
    assert len(hit) == 1 and "base64" in hit[0]["lesson"]
    by_tag = exp.search("", tags=["java"])
    assert len(by_tag) == 1 and "actuator" in by_tag[0]["lesson"]


def test_recall_uses_technology_fingerprint_and_caps_three(repo):
    repo.add_surface_node("tech:spring", "technology", attrs={"name": "Spring Boot"})
    for index in range(5):
        exp.add(f"Spring Boot {index}", f"结论 {index}", tags=["spring boot"], evidence=[f"t{index}"])
    exp.add("PHP 5.6", "无关经验", tags=["php"], evidence=["t9"])

    entries = exp.recall(repo, limit=3)
    assert len(entries) == 3
    assert all("spring boot" in entry["tags"] for entry in entries)


def test_miss_twice_archives_experience():
    item = exp.add("WAF 按 payload 断流", "别重试", tags=["waf"], evidence=["t1"])
    assert exp.record_miss(item["id"]) == {"ok": True, "misses": 1, "archived": False}
    second = exp.record_miss(item["id"])
    assert second["archived"] is True
    assert exp.search("") == []          # 归档后不再进入检索/召回
    assert len(exp.search("", include_archived=True)) == 1


def test_prune_archives_idle_entries():
    item = exp.add("很久没人用", "结论", tags=["x"], evidence=["t1"])
    conn = exp._connect()
    conn.execute("UPDATE experience SET created_at='2020-01-01T00:00:00' WHERE id=?",
                 (item["id"],))
    conn.commit()
    conn.close()
    out = exp.prune()
    assert out["archived_by_idle"] == 1


def test_prompt_injects_at_most_three_entries(repo):
    from rangers.agent_chat.workflow import build_workflow_prompt

    repo.add_surface_node("tech:spring", "technology", attrs={"name": "Spring Boot"})
    for index in range(4):
        exp.add("Spring Boot", f"结论 {index}", tags=["spring boot"], evidence=[f"t{index}"])

    prompt = build_workflow_prompt(repo, repo.db_path.parent)
    block = prompt.split("# 过往经验")[-1]
    assert block.count("\n- [") == 3
    assert "另有 1 条" in block


def test_tool_requires_evidence_and_caps_daily_writes(repo, tmp_path):
    from rangers.agent_chat.workflow import make_workflow_tools
    from rangers.config import RangersConfig

    tools = {t.name: t for t in make_workflow_tools(repo, tmp_path, RangersConfig())}
    assert "error" in json.loads(tools["experience_note"].invoke(
        {"condition": "c", "lesson": "l", "evidence": ""}))

    for index in range(6):
        out = json.loads(tools["experience_note"].invoke(
            {"condition": f"Spring Boot {index}", "lesson": f"结论 {index}",
             "evidence": f"t-{index}"}))
    assert "error" in out and "5 条" in out["error"]      # 第 6 次要被拦
    assert exp.stats()["total"] == 5


def test_chat_prompt_also_gets_experience_block(repo):
    """聊天模式 (非流程) 也要能看到经验块 —— 否则"驾驶"以外的入口白沉淀。"""
    from rangers.agent_chat.graph import build_system_prompt

    repo.add_surface_node("tech:spring", "technology", attrs={"name": "Spring Boot"})
    exp.add("Spring Boot", "actuator 被拦不代表不存在", tags=["spring boot"], evidence=["t1"])
    assert "过往经验" in build_system_prompt(repo, repo.db_path.parent)
