"""检测引擎插件化 (§6.1): 把"某类漏洞怎么测"的**内容**外置成声明式资产。

现状问题 (OPTIMIZATION_ROADMAP §6.1): "能测什么"硬编码在 `tools/payloadgen.LADDERS`
(纯字符串阶梯) 与各 agent 的 if-else 里; 加一个漏洞类要改 4 处代码, 判定强度与证据
契约无法复用。这里把**检测定义**抽成 `references/detections/*.toml`:

    [detection]                    类名 / 角色 / 严重度
    [detection.applicable]         适用面 (参数种类 / 最小攻击面) —— 给规划与投影做过滤
    [[detection.depths]]           深度阶梯: id + payloads (+ notes) —— 对齐 DEPTH_CORE 粒度
    [detection.verdict]            技术 → 判定分支名 (证据求值器据此选分支)
    [detection.evidence_contract]  该门类的严格证据长什么样 (required 字段清单)

与 playbooks 的分工: playbook 是**流程** (先做什么后做什么), detection 是**内容**
(每个技术用什么 payload、判定要什么证据)。二者互相引用, 都是可评审资产。

接线程度 (诚实标注): `depths` 已被 `payloadgen.ladder()` 消费 —— 声明式深度**追加**
硬编码阶梯里没有的 id, 让"没有执行器的类"(ssrf/upload) 也能给出 payload 供 AI 手工
测试; `verdict` / `evidence_contract` 作为判定提示进入 `generate_payloads` 输出。
**未做**: verdict 声明尚未接到 `core/validation.py` 的通用求值器, agent 执行器也还没按
`applicable` 过滤 —— 那要改各 agent 的 if-else, 属下一阶段 (见路线图)。

纪律 (与 `core/playbooks` 同款): 坏一条**立刻抛错**, 不静默跳过 —— 检测定义是资产,
悄悄少一条等于悄悄少测一类。
"""
from __future__ import annotations

import json
import tomllib
from pathlib import Path

from rangers.core.frozen import references_dir

# 与 playbooks/knowledge 同处 references/ (可评审资产, 且打包时 references/ 两路都带:
# spec 的 _internal 兜底 + build_win 拷到 exe 旁)。路线图草案写的是 data/detections/,
# 这里落到 references/ 是为了保证冻结环境一定拿得到。
DETECTIONS_SUBDIR = Path("references") / "detections"
MAX_NAME_CHARS = 80
SEVERITIES = ("low", "medium", "high", "critical")
# applicable.param_kinds 的合法取值 = core/requests.mutate 支持的参数位置。
PARAM_KINDS = ("query", "form", "json", "body", "path", "header", "cookie")
# applicable.min_surface 目前只支持 "parameter" (需要参数节点作为最小攻击面)。
MIN_SURFACES = ("parameter",)


def detections_dir(root: Path | None = None) -> Path:
    return Path(root) if root is not None else references_dir() / "detections"


def known_vuln_classes() -> frozenset[str]:
    """合法漏洞类 = 有严重度定义的 + 有执行器映射的 + 有知识语料的。"""
    from rangers.agents.domain import SEVERITY
    from rangers.core.dag import CLASS_TO_ROLE
    from rangers.core.knowledge import VULN_SLUGS
    return frozenset(set(SEVERITY) | set(CLASS_TO_ROLE) | set(VULN_SLUGS))


def known_roles() -> frozenset[str]:
    from rangers.core import knowledge
    return frozenset(set(knowledge.ROLE_SOURCES) | set(knowledge.MOBILE_ROLE_SOURCES)
                     | {"report-agent"})


def _normalize(spec: dict, path: Path) -> dict:
    spec.setdefault("name", spec.get("class", path.stem))
    spec.setdefault("applicable", {})
    spec.setdefault("depths", [])
    spec.setdefault("verdict", {})
    spec.setdefault("evidence_contract", {})
    spec["_path"] = str(path)
    return spec


def _load_file(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ValueError(f"检测定义读取失败 {path.name}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"检测定义解析失败 {path.name}: {exc}") from exc
    spec = data.get("detection") or data
    if not isinstance(spec, dict) or not str(spec.get("class") or "").strip():
        raise ValueError(f"检测定义缺 class: {path.name}")
    return _normalize(spec, path)


def load_detections(directory: Path | None = None) -> list[dict]:
    root = detections_dir(directory)
    if not root.is_dir():
        return []
    return [_load_file(path) for path in sorted(root.glob("*.toml"))]


def get_detection(vuln_class: str, directory: Path | None = None) -> dict | None:
    for spec in load_detections(directory):
        if spec["class"] == vuln_class:
            return spec
    return None


def depths(vuln_class: str, directory: Path | None = None) -> list[tuple[str, list[str]]]:
    """声明式深度阶梯 `[(depth_id, payloads)]`; 无定义返回 []。"""
    spec = get_detection(vuln_class, directory)
    if not spec:
        return []
    out: list[tuple[str, list[str]]] = []
    for depth in spec.get("depths") or []:
        if not isinstance(depth, dict):
            continue
        depth_id = str(depth.get("id") or "").strip()
        payloads = [str(item) for item in (depth.get("payloads") or [])]
        if depth_id and payloads:
            out.append((depth_id, payloads))
    return out


def verdict_map(vuln_class: str, directory: Path | None = None) -> dict[str, str]:
    """技术 → 判定分支名 (缺省空表)。"""
    spec = get_detection(vuln_class, directory)
    if not spec:
        return {}
    raw = (spec.get("verdict") or {}).get("technique_map") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(key): str(value) for key, value in raw.items()}


def verdict_for(vuln_class: str, technique: str, directory: Path | None = None) -> str | None:
    """技术 → 声明式判定分支名; 未声明返回 None。"""
    return verdict_map(vuln_class, directory).get(technique)


def verdict_kind(vuln_class: str, branch: str, directory: Path | None = None) -> str | None:
    """判定分支 → 通用证明类型 (`verdict.kinds` 声明); 未声明返回 None。

    分支名是给人看/给资产引用的标签 (如 `ssrf-oast`), 证明类型是给求值器的**通用**
    契约 (如 `stored-readback`) —— 多个分支可共用同一证明类型。
    """
    spec = get_detection(vuln_class, directory)
    if not spec:
        return None
    raw = (spec.get("verdict") or {}).get("kinds") or {}
    if not isinstance(raw, dict):
        return None
    kind = raw.get(branch)
    return str(kind) if kind else None


def evidence_contract(vuln_class: str, directory: Path | None = None) -> list[str]:
    """该门类要求的证据字段清单 (缺省空表)。"""
    spec = get_detection(vuln_class, directory)
    if not spec:
        return []
    required = (spec.get("evidence_contract") or {}).get("required") or []
    return [str(item) for item in required] if isinstance(required, list) else []


def _node_location(node) -> str | None:
    try:
        attrs = json.loads(node["attrs_json"] or "{}")
    except (json.JSONDecodeError, TypeError, KeyError):
        return None
    return attrs.get("in") or None


def applicable(vuln_class: str, node, directory: Path | None = None) -> str | None:
    """声明式适用面判定: 适用返回 None, 不适用返回原因 (人类可读)。

    只对有 detection 定义且声明了 `applicable` 的类生效 —— 无定义/无声明一律不拦
    (既有类不受影响)。`min_surface="parameter"` 要求节点是参数节点;
    `param_kinds` 对齐参数节点的 `attrs["in"]` (query/form/json/...)。规划与 plan_add
    据此过滤: 不给"声明了适用面"的类造不匹配的攻击点 (否则会造出无法闭合的假缺口)。
    """
    spec = get_detection(vuln_class, directory)
    if not spec:
        return None
    rule = spec.get("applicable") or {}
    if not isinstance(rule, dict) or not rule:
        return None
    node_id = node["id"] if node is not None else "?"
    kind = node["kind"] if node is not None else None
    if rule.get("min_surface") == "parameter" and kind != "parameter":
        return f"{vuln_class} 声明 min_surface=parameter, 但节点 {node_id} 是 {kind!r}"
    kinds = rule.get("param_kinds")
    if kinds:
        location = _node_location(node)
        if location is None:
            return (f"{vuln_class} 声明 param_kinds={list(kinds)}, "
                    f"但节点 {node_id} 无参数位置 (attrs.in)")
        if location not in kinds:
            return (f"{vuln_class} 声明 param_kinds={list(kinds)}, "
                    f"节点 {node_id} 的位置是 {location!r}")
    return None


def index(directory: Path | None = None) -> list[dict]:
    return [{"class": spec["class"], "name": spec.get("name"), "role": spec.get("role"),
             "severity": spec.get("severity"),
             "depths": len(spec.get("depths") or []),
             "techniques": [str(d.get("id")) for d in (spec.get("depths") or [])
                            if isinstance(d, dict)]}
            for spec in load_detections(directory)]


def validate_detections(directory: Path | None = None) -> list[dict]:
    """资产校验 (供 CLI/CI 用): 返回 [{file, code, message}]; 空列表 = 全过。

    检查项照 `playbooks.validate_playbooks` 的思路, 针对本仓库的 detection 定义:
    class 必须与文件名一致且真实存在、角色/严重度合法、深度 id 唯一且 payloads 非空、
    verdict.technique_map 的技术名必须真的在深度里 (挡住"改了阶梯忘了改判定"的笔误)。
    """
    root = detections_dir(directory)
    if not root.is_dir():
        return [{"file": str(root), "code": "missing-dir",
                 "message": f"检测定义目录不存在: {root}"}]
    errors: list[dict] = []
    seen: dict[str, str] = {}
    classes = known_vuln_classes()
    roles = known_roles()
    for path in sorted(root.glob("*.toml")):
        def bad(code: str, message: str) -> None:
            errors.append({"file": path.name, "code": code, "message": message})

        try:
            with path.open("rb") as fh:
                data = tomllib.load(fh)
        except OSError as exc:
            bad("read", f"读取失败: {exc}")
            continue
        except tomllib.TOMLDecodeError as exc:
            bad("parse", f"TOML 解析失败: {exc}")
            continue
        spec = data.get("detection") or data
        if not isinstance(spec, dict):
            bad("shape", "缺少 [detection] 表")
            continue

        vuln_class = str(spec.get("class") or "").strip()
        if not vuln_class:
            bad("class-missing", "缺 class")
        elif vuln_class != path.stem:
            bad("class-mismatch", f"class={vuln_class!r} 与文件名 {path.stem!r} 不一致")
        elif vuln_class in seen:
            bad("class-duplicate", f"class 与 {seen[vuln_class]} 重复")
        else:
            seen[vuln_class] = path.name
        if vuln_class and vuln_class not in classes:
            bad("class-unknown",
                f"未知 class={vuln_class!r} (允许: {', '.join(sorted(classes))})")

        name = str(spec.get("name") or "").strip()
        if not name:
            bad("name-missing", "缺 name")
        elif len(name) > MAX_NAME_CHARS:
            bad("name-too-long", f"name {len(name)} 字, 上限 {MAX_NAME_CHARS}")

        role = str(spec.get("role") or "").strip()
        if role and role not in roles:
            bad("role-unknown", f"未知角色 {role!r}")
        severity = str(spec.get("severity") or "").strip()
        if severity and severity not in SEVERITIES:
            bad("severity-unknown",
                f"未知 severity={severity!r} (允许: {', '.join(SEVERITIES)})")

        applicable_rule = spec.get("applicable") or {}
        if applicable_rule and not isinstance(applicable_rule, dict):
            bad("applicable-shape", "applicable 必须是表")
        elif isinstance(applicable_rule, dict):
            min_surface = applicable_rule.get("min_surface")
            if min_surface and min_surface not in MIN_SURFACES:
                bad("applicable-min-surface",
                    f"未知 min_surface={min_surface!r} (允许: {', '.join(MIN_SURFACES)})")
            param_kinds = applicable_rule.get("param_kinds")
            if param_kinds is not None:
                if not isinstance(param_kinds, list) or not param_kinds:
                    bad("applicable-param-kinds-shape", "applicable.param_kinds 必须是非空数组")
                else:
                    unknown_kinds = [k for k in param_kinds if k not in PARAM_KINDS]
                    if unknown_kinds:
                        bad("applicable-param-kinds-unknown",
                            f"未知 param_kinds {unknown_kinds} (允许: {', '.join(PARAM_KINDS)})")

        depth_ids: set[str] = set()
        for i, depth in enumerate(spec.get("depths") or [], 1):
            if not isinstance(depth, dict):
                bad("depth-shape", f"第 {i} 个深度不是表")
                continue
            depth_id = str(depth.get("id") or "").strip()
            if not depth_id:
                bad("depth-id-missing", f"第 {i} 个深度缺 id")
                continue
            if depth_id in depth_ids:
                bad("depth-id-duplicate", f"深度 id 重复: {depth_id}")
            depth_ids.add(depth_id)
            payloads = depth.get("payloads")
            if not isinstance(payloads, list) or not payloads:
                bad("depth-payloads-empty", f"深度 {depth_id} 的 payloads 必须是非空数组")
            elif not all(isinstance(item, str) and item for item in payloads):
                bad("depth-payloads-type", f"深度 {depth_id} 的 payloads 必须都是非空字符串")
        if not depth_ids:
            bad("depths-missing", "至少要有一条深度阶梯")

        technique_map = (spec.get("verdict") or {}).get("technique_map") or {}
        if not isinstance(technique_map, dict):
            bad("verdict-shape", "verdict.technique_map 必须是映射")
        else:
            unknown = [key for key in technique_map if key not in depth_ids]
            if unknown:
                bad("verdict-unknown-technique",
                    f"verdict 引用了不存在的深度 {unknown} (可用: {sorted(depth_ids)})")

        kinds = (spec.get("verdict") or {}).get("kinds") or {}
        if not isinstance(kinds, dict):
            bad("verdict-kinds-shape", "verdict.kinds 必须是映射 (分支名 → 通用证明类型)")
        elif isinstance(technique_map, dict):
            branches = set(technique_map.values())
            for branch, kind in kinds.items():
                if branch not in branches:
                    bad("verdict-kinds-unknown-branch",
                        f"verdict.kinds 引用了 technique_map 未声明的分支 {branch!r}"
                        f" (可用: {sorted(branches)})")
                if not isinstance(kind, str) or not kind.strip():
                    bad("verdict-kinds-type",
                        f"verdict.kinds[{branch!r}] 必须是非空字符串")

        required = (spec.get("evidence_contract") or {}).get("required")
        if required is not None and not isinstance(required, list):
            bad("evidence-shape", "evidence_contract.required 必须是数组")
    return errors