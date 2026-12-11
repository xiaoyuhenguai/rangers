"""检测引擎插件化 (§6.1): 声明式检测定义的契约、资产完整性与接线。

三件事必须同时成立:
1. **出厂资产干净**: references/detections/*.toml 全部通过校验 (class 与文件名一致、
   角色/严重度合法、verdict 只引用真实深度);
2. **声明式深度真的进了阶梯**: ssrf 补出硬编码缺的 oast, upload 从无到有;
3. **门禁没被顺手放松**: mandatory_techniques 只读硬编码 LADDERS —— 声明式深度绝不
   自动进 depth_json, 否则会造出无执行器可闭合的永久缺口。

负例必须成对存在: 一个永远返回空列表的校验器也能让正例通过。
"""
from __future__ import annotations

import json
import textwrap
from pathlib import Path

from rangers.agent_chat.tools import make_tools
from rangers.config import RangersConfig
from rangers.core import detections as D
from rangers.core.state import StateRepo
from rangers.tools.payloadgen import LADDERS, generate, ladder, mandatory_techniques


# ---- 1. 出厂资产完整性 -------------------------------------------------------

def test_shipped_detections_all_validate():
    assert D.validate_detections() == []


def test_shipped_detections_cover_the_pilot_classes():
    classes = {item["class"] for item in D.index()}
    assert {"ssrf", "upload"} <= classes, f"缺试点类: {sorted({'ssrf', 'upload'} - classes)}"


def test_every_detection_has_role_and_depths():
    for spec in D.load_detections():
        assert spec.get("role"), f"{spec['class']} 没绑角色"
        assert spec.get("depths"), f"{spec['class']} 没有深度阶梯"
        for depth in spec["depths"]:
            assert depth.get("id"), f"{spec['class']} 有深度缺 id"
            assert depth.get("payloads"), f"{spec['class']}/{depth.get('id')} payloads 为空"


def test_detection_roles_are_real():
    roles = D.known_roles()
    for spec in D.load_detections():
        assert spec["role"] in roles, f"{spec['class']} 绑了不存在的角色 {spec['role']}"


def test_detection_class_matches_filename():
    for path in D.detections_dir().glob("*.toml"):
        assert D.get_detection(path.stem) is not None


# ---- 2. 接线: 声明式深度真的进了阶梯 ------------------------------------------

def test_ssrf_declarative_depth_supplements_hardcoded_ladder():
    techniques = [technique for technique, _ in ladder("ssrf")]
    # 硬编码原有的维度不能被覆盖
    assert {"internal-probe", "file-scheme", "dns-rebind-safe"} <= set(techniques)
    # 声明式补出的带外确认维度
    assert "oast" in techniques
    # 硬编码在前, 声明式追加在后 (优先级明确)
    assert techniques.index("internal-probe") < techniques.index("oast")


def test_upload_gets_a_ladder_that_hardcoding_lacked():
    assert "upload" not in LADDERS
    techniques = {technique for technique, _ in ladder("upload")}
    assert {"content-type", "extension", "magic-bypass", "path-traversal"} <= techniques
    assert generate("upload"), "upload 声明式阶梯应能产出 payload"


def test_generate_flags_unresolved_oast_until_url_supplied():
    without = [p for p in generate("ssrf") if p.technique == "oast"]
    assert without and all(p.unresolved and "{oast}" in p.payload for p in without)

    with_url = [p for p in generate("ssrf", oast_url="http://oast.test/tok")
                if p.technique == "oast"]
    assert with_url and all(not p.unresolved for p in with_url)
    assert all("oast.test" in p.payload for p in with_url)


# ---- 3. 门禁没被放松: 声明式深度不进 depth_json --------------------------------

def test_mandatory_techniques_ignore_declarative_depths():
    """声明式阶梯只用于 payload 生成; 写进 depth_json 会造出无人能闭合的缺口。"""
    assert mandatory_techniques("upload") == []
    assert mandatory_techniques("ssrf") == ["internal-probe", "file-scheme", "dns-rebind-safe"]


# ---- 4. Agent 工具接线 -------------------------------------------------------

def test_generate_payloads_tool_carries_verdict_and_contract(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    try:
        tools = {t.name: t for t in make_tools(repo, tmp_path, RangersConfig())}
        result = json.loads(tools["generate_payloads"].invoke(
            {"vuln_class": "upload", "param_value": "1"}))
        techniques = {p["technique"] for p in result["payloads"]}
        assert {"content-type", "extension"} <= techniques
        assert result["verdict_map"]["extension"] == "upload-accepted"
        assert result["evidence_contract"] == ["pairs", "parameter", "location"]

        ssrf = json.loads(tools["generate_payloads"].invoke(
            {"vuln_class": "ssrf", "param_value": "1"}))
        assert "oast_required" in ssrf
        assert any(p.get("unresolved") for p in ssrf["payloads"])

        resolved = json.loads(tools["generate_payloads"].invoke(
            {"vuln_class": "ssrf", "param_value": "1", "oast_url": "http://oast.test/t"}))
        assert "oast_required" not in resolved
    finally:
        repo.close()


# ---- 5. 校验器的负例 (噪音必须被点名) ---------------------------------------

def _write(tmp_path, name: str, body: str):
    directory = tmp_path / "det"
    directory.mkdir(exist_ok=True)
    (directory / f"{name}.toml").write_text(textwrap.dedent(body), encoding="utf-8")
    return directory


def _codes(errors):
    return {e["code"] for e in errors}


def test_validator_accepts_a_minimal_valid_spec(tmp_path):
    directory = _write(tmp_path, "ok-min", """
        [detection]
        class = "ok-min"
        name = "最小可用"
        role = "injection-agent"
        severity = "high"
        [[detection.depths]]
        id = "probe"
        payloads = ["x"]
    """)
    # class 名不是真实漏洞类, 只验证结构字段以外的检查不会误报
    codes = _codes(D.validate_detections(directory))
    assert "parse" not in codes and "shape" not in codes and "depths-missing" not in codes
    assert "class-unknown" in codes


def test_validator_flags_class_filename_mismatch(tmp_path):
    directory = _write(tmp_path, "realname", """
        [detection]
        class = "othername"
        name = "x"
        [[detection.depths]]
        id = "probe"
        payloads = ["x"]
    """)
    assert "class-mismatch" in _codes(D.validate_detections(directory))


def test_validator_flags_unknown_role_and_severity(tmp_path):
    directory = _write(tmp_path, "ssrf", """
        [detection]
        class = "ssrf"
        name = "x"
        role = "ghost-agent"
        severity = "catastrophic"
        [[detection.depths]]
        id = "probe"
        payloads = ["x"]
    """)
    codes = _codes(D.validate_detections(directory))
    assert "role-unknown" in codes and "severity-unknown" in codes


def test_validator_flags_empty_payloads(tmp_path):
    directory = _write(tmp_path, "upload", """
        [detection]
        class = "upload"
        name = "x"
        [[detection.depths]]
        id = "probe"
        payloads = []
    """)
    assert "depth-payloads-empty" in _codes(D.validate_detections(directory))


def test_validator_flags_verdict_referencing_missing_depth(tmp_path):
    directory = _write(tmp_path, "ssrf", """
        [detection]
        class = "ssrf"
        name = "x"
        [[detection.depths]]
        id = "probe"
        payloads = ["x"]
        [detection.verdict]
        technique_map = { typo-technique = "x" }
    """)
    assert "verdict-unknown-technique" in _codes(D.validate_detections(directory))


def test_validator_flags_broken_toml(tmp_path):
    directory = _write(tmp_path, "broken", """
        [detection
        class = "broken"
    """)
    assert "parse" in _codes(D.validate_detections(directory))


def test_validator_reports_missing_directory(tmp_path):
    errors = D.validate_detections(tmp_path / "nope")
    assert _codes(errors) == {"missing-dir"}


def test_loader_is_tolerant_of_missing_dir():
    assert D.load_detections(Path("no-such-dir")) == []