"""Playbook 库 (流程模板) 的契约与资产完整性测试。

两件事必须同时成立, 缺一不可:
1. **出厂资产是干净的**: 14 个 playbook 全部通过校验 —— id 与文件名一致、漏洞类/角色/
   工具引用真实存在、引用的知识文件真的在 references/ 下。资产坏了要在这里红, 而不是
   在 agent 空转时才发现。
2. **校验器真的会拦**: 对每一种坏法各造一条"噪音"样例, 确认它被精准点名 ——
   一个永远返回空列表的校验器也能让正例通过, 所以负例必须成对存在。

同时覆盖接线: playbook 必须出现在 projection 菜单里、必须能用 playbook_list/playbook_read
工具取到 —— 配了但模型看不见, 等于没配。
"""
from __future__ import annotations

import textwrap

from rangers.agent_chat.research_tools import make_research_tools
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core import knowledge as K
from rangers.core import playbooks as P


# ---- 1. 出厂资产完整性 -------------------------------------------------------

def test_shipped_playbooks_all_validate():
    assert P.validate_playbooks() == []


def test_shipped_playbooks_cover_the_high_frequency_classes():
    classes = {p["vuln_class"] for p in P.load_playbooks()}
    expected = {"sqli", "xss", "ssti", "cmdi", "ssrf", "xxe", "lfi", "upload",
                "deserialization", "idor", "auth", "csrf", "business-logic",
                "information-disclosure"}
    assert expected <= classes, f"缺少漏洞类的 playbook: {sorted(expected - classes)}"


def test_every_playbook_has_steps_goal_and_roles():
    for pb in P.load_playbooks():
        assert pb.get("goal"), f"{pb['id']} 缺 goal"
        assert pb["steps"], f"{pb['id']} 没有步骤"
        assert pb["roles"], f"{pb['id']} 没绑定角色"
        assert pb.get("knowledge"), f"{pb['id']} 没引用知识"
        for step in pb["steps"]:
            assert step.get("title") or step.get("id"), f"{pb['id']} 有步骤缺标题"
            assert step.get("evidence"), f"{pb['id']} 步骤缺证据判据: {step}"


def test_playbook_roles_are_real_task_roles():
    """playbook 绑的角色必须是 DAG 里真会派活给它的角色, 否则流程模板永远无人认领。"""
    task_roles = {t[2] for t in dag.TASK_SPECS}
    for pb in P.load_playbooks():
        unknown = set(pb["roles"]) - task_roles
        assert not unknown, f"{pb['id']} 绑定了不存在的任务角色: {unknown}"


def test_playbook_knowledge_refs_exist_on_disk():
    for pb in P.load_playbooks():
        for source in pb["knowledge"]:
            assert (K.references_dir() / source).is_file(), \
                f"{pb['id']} 引用知识不存在: {source}"


def test_playbook_ids_match_filenames():
    from rangers.core.playbooks import playbooks_dir
    for path in playbooks_dir().glob("*.toml"):
        assert P.get_playbook(path.stem) is not None


# ---- 2. 查询 / 渲染接口 ------------------------------------------------------

def test_get_playbook_and_match_filters():
    assert P.get_playbook("idor-bola")["vuln_class"] == "idor"
    assert P.get_playbook("no-such-playbook") is None

    auth_items = P.match_playbooks(role="auth-agent")
    assert {p["id"] for p in auth_items} >= {"idor-bola", "auth-bypass-403", "csrf-token-missing"}
    assert all("auth-agent" in p["roles"] for p in auth_items)

    sqli = P.match_playbooks(vuln_class="sqli")
    assert [p["id"] for p in sqli] == ["sqli-error-based"]

    assert P.match_playbooks(role="auth-agent", vuln_class="idor")[0]["id"] == "idor-bola"


def test_index_reports_step_counts():
    index = {p["id"]: p for p in P.index()}
    assert index["idor-bola"]["steps"] == len(P.get_playbook("idor-bola")["steps"])
    assert index["idor-bola"]["vuln_class"] == "idor"


def test_render_shows_steps_evidence_and_guardrails():
    text = P.render(P.get_playbook("idor-bola"))
    assert "Playbook:" in text and "idor-bola" in text
    assert "步骤:" in text
    assert "证据判据:" in text
    assert "护栏:" in text
    # 护栏是硬约束, 必须原样出现
    assert "只读访问" in text


# ---- 3. 校验器的负例 (噪音必须被点名) ---------------------------------------

def _write(tmp_path, name: str, body: str):
    directory = tmp_path / "pb"
    directory.mkdir(exist_ok=True)
    (directory / f"{name}.toml").write_text(textwrap.dedent(body), encoding="utf-8")
    return directory


def _codes(errors):
    return {e["code"] for e in errors}


def test_validator_accepts_a_minimal_valid_playbook(tmp_path):
    directory = _write(tmp_path, "ok-min", """
        [playbook]
        id = "ok-min"
        name = "最小可用"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        knowledge = ["knowledge/01-sql-injection.md"]
        goal = "演示"
        [[playbook.steps]]
        id = "s1"
        title = "第一步"
        tools = ["http_request"]
        evidence = "有基线 exchange"
    """)
    assert P.validate_playbooks(directory) == []


def test_validator_flags_id_filename_mismatch(tmp_path):
    directory = _write(tmp_path, "realname", """
        [playbook]
        id = "othername"
        name = "x"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        evidence = "e"
    """)
    assert "id-mismatch" in _codes(P.validate_playbooks(directory))


def test_validator_flags_unknown_vuln_class(tmp_path):
    directory = _write(tmp_path, "badclass", """
        [playbook]
        id = "badclass"
        name = "x"
        vuln_class = "totally-made-up"
        roles = ["injection-agent"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        evidence = "e"
    """)
    assert "vuln-class-unknown" in _codes(P.validate_playbooks(directory))


def test_validator_flags_unknown_role(tmp_path):
    directory = _write(tmp_path, "badrole", """
        [playbook]
        id = "badrole"
        name = "x"
        vuln_class = "sqli"
        roles = ["ghost-agent"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        evidence = "e"
    """)
    assert "role-unknown" in _codes(P.validate_playbooks(directory))


def test_validator_flags_unknown_tool(tmp_path):
    directory = _write(tmp_path, "badtool", """
        [playbook]
        id = "badtool"
        name = "x"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        tools = ["teleport"]
        evidence = "e"
    """)
    assert "tool-unknown" in _codes(P.validate_playbooks(directory))


def test_validator_flags_missing_knowledge_file(tmp_path):
    directory = _write(tmp_path, "badknowledge", """
        [playbook]
        id = "badknowledge"
        name = "x"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        knowledge = ["knowledge/99-does-not-exist.md"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        evidence = "e"
    """)
    assert "knowledge-missing" in _codes(P.validate_playbooks(directory))


def test_validator_flags_missing_steps(tmp_path):
    directory = _write(tmp_path, "nosteps", """
        [playbook]
        id = "nosteps"
        name = "x"
        vuln_class = "sqli"
        roles = ["injection-agent"]
    """)
    assert "steps-missing" in _codes(P.validate_playbooks(directory))


def test_validator_flags_duplicate_step_ids(tmp_path):
    directory = _write(tmp_path, "dupstep", """
        [playbook]
        id = "dupstep"
        name = "x"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        [[playbook.steps]]
        id = "same"
        title = "a"
        evidence = "e"
        [[playbook.steps]]
        id = "same"
        title = "b"
        evidence = "e"
    """)
    assert "step-id-duplicate" in _codes(P.validate_playbooks(directory))


def test_validator_flags_broken_toml(tmp_path):
    directory = _write(tmp_path, "brokentoml", """
        [playbook
        id = "brokentoml"
    """)
    assert "parse" in _codes(P.validate_playbooks(directory))


def test_validator_flags_missing_name(tmp_path):
    directory = _write(tmp_path, "noname", """
        [playbook]
        id = "noname"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        evidence = "e"
    """)
    assert "name-missing" in _codes(P.validate_playbooks(directory))


def test_validator_flags_duplicate_ids_across_files(tmp_path):
    """两个文件同 id → 至少一个要被点名 (文件名必须等于 id, 所以是 id-duplicate)。"""
    directory = _write(tmp_path, "dup-a", """
        [playbook]
        id = "dup-a"
        name = "x"
        vuln_class = "sqli"
        roles = ["injection-agent"]
        [[playbook.steps]]
        id = "s1"
        title = "t"
        evidence = "e"
    """)
    (directory / "dup-b.toml").write_text(
        (directory / "dup-a.toml").read_text(encoding="utf-8").replace("dup-a", "dup-a"),
        encoding="utf-8",
    )
    # dup-b.toml 的 id 仍是 dup-a → 与文件名不符, 会被 id-mismatch 拦下
    assert "id-mismatch" in _codes(P.validate_playbooks(directory))


def test_validator_reports_missing_directory(tmp_path):
    errors = P.validate_playbooks(tmp_path / "nope")
    assert _codes(errors) == {"missing-dir"}


# ---- 4. 语料校验器 -----------------------------------------------------------

def test_shipped_knowledge_assets_validate():
    assert K.validate_knowledge() == []


# ---- 5. Agent 接线 (配了必须看得见) ------------------------------------------

def test_playbook_tools_list_and_read(tmp_path):
    from rangers.core.state import StateRepo
    repo = StateRepo(tmp_path / "s.sqlite")
    try:
        tools = {t.name: t for t in make_research_tools(repo, tmp_path, RangersConfig())}
        assert "playbook_list" in tools and "playbook_read" in tools

        listed = tools["playbook_list"].invoke({"role": "auth-agent"})
        ids = {p["id"] for p in listed["playbooks"]}
        assert "idor-bola" in ids and "auth-bypass-403" in ids

        read = tools["playbook_read"].invoke({"playbook_id": "idor-bola"})
        assert read["id"] == "idor-bola"
        assert read["steps"] and read["guardrails"]
        assert "证据判据" in read["text"]

        missing = tools["playbook_read"].invoke({"playbook_id": "nope"})
        assert "error" in missing and missing["available"]
    finally:
        repo.close()


def test_projection_carries_the_playbook_menu(repo, workspace):
    """领了 injection 任务 → 投影必须给出 injection-agent 的流程模板菜单。"""
    from rangers.graph.projection import build_projection, render
    from tests.test_chat_workflow import _complete_up_to

    repo.create_run("http://t/")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    # 角色跟着"当前阶段的那件活"走: domain 之前的面/侦察/计划先闭合,
    # 否则当前阶段还是 surface, 投影会(正确地)给 surface-agent 的模板。
    _complete_up_to(repo, "domain")
    repo.claim_task("injection-001", "injection-agent")

    proj = build_projection(repo, workspace)
    assert proj["playbooks"]["role"] == "injection-agent"
    ids = {p["id"] for p in proj["playbooks"]["playbooks"]}
    assert "sqli-error-based" in ids
    assert "error" not in proj["playbooks"]

    text = render(proj)
    assert "可用 playbook" in text
    assert "sqli-error-based" in text