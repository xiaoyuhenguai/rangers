"""角色知识注入 —— 参考上游实现 的成熟设计（不是"让模型自己想起来读知识"）。

上游平台 的四件套（`packages/pentest-core/src/knowledge.ts` + `agents.ts:knowledgeMenuSection`）：

1. **ROLE_SOURCES**：角色 → 该角色该读的知识清单。写死映射，不让模型猜要读哪篇；
   移动端平台再追加 `MOBILE_ROLE_SOURCES`。
2. **菜单内联进提示词**：每篇一行"路径 — 首标题 (N 行, M 节)"，配一句"按需渐进读取，勿全量"。
   模型看得见"我能读什么"，才会去读。
3. **三级渐进读取**：无 `source` → 索引；有 `source` → 该文件的**节树**（id + 行范围）；
   `source` + `section` → 单节正文；`full=True` 是逃生舱（整篇）。
   配套两个细节：`find_section` 优先匹配**最深**的那一节（标题查询通常指子节），
   `related_sections` 返回相邻的前 3 后 5 节 —— 语料按技术族相邻排列，这就是
   "这一招不行，就试这些"的菜单。
4. **readiness 门禁**：该角色要求的文件必须真的加载过（记 sha256），否则**不许开始主动测试**。
   这是把"知识注入"从建议变成纪律的关键：只靠提示词说"请先读知识"，模型会跳过。

本模块只依赖 `references/`（只读），不写业务数据；readiness 落在工作区状态库。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from rangers.core.frozen import references_dir

# ---- 0. frontmatter 四类索引 + 触发/退出契约 (§6.2) --------------------------
#
# 语料文件头部的 YAML frontmatter 是**机读索引**: 让"检测到技术栈/漏洞类即自动
# 装载相关技能"成为可能, 而不是靠人/模型按标题猜。字段分两组:
#   索引维度: tech_stack / cwe_ids / chains_with / severity_boost (照抄 上游平台 SKILL.md)
#   触发契约: whenToUse / preconditions / procedure / stopConditions (照抄 上游平台)
# stopConditions 尤其关键: 让"是否测充分"从主观判断变成可判定字段。
FRONTMATTER_RE = re.compile(r"^---\r?\n(.*?)\r?\n---\r?\n?", re.S)

FRONTMATTER_REQUIRED = ("tech_stack", "cwe_ids", "chains_with", "severity_boost",
                        "whenToUse", "preconditions", "procedure", "stopConditions")

# 台账里"允许被停测条件豁免"的结果。默认只认带证据的 `inapplicable` —— 那是"该技术
# 在本目标上确实不适用"的合法终态 (record_ledger 强制要 note)。**不认 blocked**:
# blocked 是"没测出来", 拿它豁免等于把纪律放松成走过场。
STOP_ACCEPT_RESULTS = ("inapplicable",)

# 漏洞类 slug → 知识文件。chains_with / severity_boost 用 slug 交叉引用, 便于机读解析。
VULN_SLUGS: dict[str, str] = {
    "sqli": "knowledge/01-sql-injection.md",
    "xss": "knowledge/02-xss.md",
    "ssti": "knowledge/03-ssti.md",
    "cmdi": "knowledge/04-command-injection.md",
    "ssrf": "knowledge/05-ssrf.md",
    "xxe": "knowledge/06-xxe.md",
    "lfi": "knowledge/07-path-traversal.md",
    "upload": "knowledge/08-file-upload.md",
    "auth": "knowledge/09-auth.md",
    "deserialization": "knowledge/10-deserialization.md",
    "idor": "knowledge/11-idor.md",
    "csrf": "knowledge/12-csrf.md",
    "info-disclosure": "knowledge/13-info-disclosure.md",
    "mobile-android": "knowledge/14-mobile-android.md",
    "prompt-injection": "knowledge/15-prompt-injection.md",
    "business-logic": "methodology/business-logic-scenarios.md",
}

# 内嵌进 prompt 前要剥掉的防御性段落 (进攻方不需要修复建议, 纯占 token)。
# 两个坑必须避开: ①"参考"单独出现常指攻击参考资料, 只有"参考资料/参考文献/References"才算防御段;
# ②"防御绕过 / 检测" 是**进攻**内容 (绕 WAF/绕防护), 必须用 OFFENSIVE_SECTION_RE 兜住不剥。
DEFENSIVE_SECTION_RE = re.compile(
    r"(?i)(remediat|mitigat|\breferences?\b|checklist|修复|加固建议|防御建议|防御措施|"
    r"防御视角|安全建议|参考(资料|文献)|检查清单|合规)")
OFFENSIVE_SECTION_RE = re.compile(r"(?i)(绕过|bypass|检测|探测|攻击|利用|exploit|attack|payload)")


def strip_defensive_sections(text: str) -> str:
    """剥掉正文里的修复/参考/检查清单段落 (内嵌 prompt 前调用)。

    按标题切节, 丢弃命中 DEFENSIVE_SECTION_RE 且**不含**进攻关键词的节及其正文;
    无标题结构时原样返回。含"绕过/bypass"的节即便带"防御"字样也保留 (那是攻击内容)。
    """
    sections = parse_sections(text)
    if not sections:
        return text

    def _defensive(title: str) -> bool:
        return bool(DEFENSIVE_SECTION_RE.search(title)) and not OFFENSIVE_SECTION_RE.search(title)

    keep = [s for s in sections if not _defensive(s.title)]
    if len(keep) == len(sections):
        return text
    lines = text.split("\n")
    chunks = []
    for section in keep:
        chunks.append("\n".join(lines[section.start - 1:section.end - 1]))
    return "\n".join(chunks)


def split_frontmatter(content: str) -> tuple[dict, str]:
    """拆出 (元数据, 正文)。无 frontmatter 返回 ({}, 原文); 格式坏则抛错 (不静默)。"""
    match = FRONTMATTER_RE.match(content)
    if not match:
        return {}, content
    try:
        meta = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:
        raise ValueError(f"frontmatter YAML 解析失败: {exc}") from exc
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        raise ValueError("frontmatter 必须是 YAML 映射")
    return meta, content[match.end():]


@dataclass(frozen=True)
class StopRule:
    """机读停测条件: 某技术的台账结果落在 `accept` 时, 该技术视为"已充分处理"。

    `techniques` 为空 = 覆盖该类**全部**强制技术; 通常应显式列出, 只豁免真正条件性的
    技术 (例如非 PHP 目标上的 php-filter/data-wrapper), 不要用空列表一刀切。
    """

    techniques: tuple[str, ...] = ()
    accept: tuple[str, ...] = STOP_ACCEPT_RESULTS
    reason: str = ""


@dataclass(frozen=True)
class KnowledgeMeta:
    """一篇知识文档的机读元数据 (缺字段时给安全默认值)。"""

    source: str
    tech_stack: tuple[str, ...] = ()
    cwe_ids: tuple[str, ...] = ()
    chains_with: tuple[str, ...] = ()
    severity_boost: dict[str, str] = field(default_factory=dict)
    when_to_use: str = ""
    preconditions: tuple[str, ...] = ()
    procedure: tuple[str, ...] = ()
    stop_conditions: tuple[str, ...] = ()
    stop_rules: tuple[StopRule, ...] = ()


def _as_tuple(value) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    return ()


def parse_stop_conditions(value) -> tuple[tuple[str, ...], tuple[StopRule, ...]]:
    """拆 `stopConditions` → (人类可读提示, 机读停测规则)。

    两种条目并存: 字符串进投影提示 (模型看), 映射进门禁判定 (代码看)。映射形如::

        - techniques: [php-filter, data-wrapper]
          accept: [inapplicable]          # 省略 = 只认 inapplicable
          reason: 目标非 PHP 运行时

    `reason` 必填 (空则整条丢弃) —— 没有理由的豁免无法审计。
    """
    hints: list[str] = []
    rules: list[StopRule] = []
    items = value if isinstance(value, (list, tuple)) else [value]
    for item in items:
        if isinstance(item, str):
            if item.strip():
                hints.append(item.strip())
        elif isinstance(item, dict):
            reason = str(item.get("reason") or item.get("when") or "").strip()
            if not reason:
                continue
            accept = _as_tuple(item.get("accept")) or STOP_ACCEPT_RESULTS
            rules.append(StopRule(techniques=_as_tuple(item.get("techniques")),
                                  accept=accept, reason=reason))
    return tuple(hints), tuple(rules)


def doc_meta(source: str) -> KnowledgeMeta:
    """读一篇文档的 frontmatter → KnowledgeMeta (无 frontmatter 则为空元数据)。"""
    try:
        meta, _ = split_frontmatter(_read_raw(source))
    except ValueError:
        meta = {}
    boost = meta.get("severity_boost")
    hints, rules = parse_stop_conditions(meta.get("stopConditions"))
    return KnowledgeMeta(
        source=source,
        tech_stack=_as_tuple(meta.get("tech_stack")),
        cwe_ids=_as_tuple(meta.get("cwe_ids")),
        chains_with=_as_tuple(meta.get("chains_with")),
        severity_boost={str(k): str(v) for k, v in boost.items()} if isinstance(boost, dict) else {},
        when_to_use=str(meta.get("whenToUse") or ""),
        preconditions=_as_tuple(meta.get("preconditions")),
        procedure=_as_tuple(meta.get("procedure")),
        stop_conditions=hints,
        stop_rules=rules,
    )


def stop_rules_for(vuln_class: str) -> list[StopRule]:
    """某漏洞类的机读停测条件 (经 VULN_SLUGS 找到知识文档; 无映射/无规则返回 [])。"""
    source = VULN_SLUGS.get(vuln_class)
    if not source:
        return []
    try:
        return list(doc_meta(source).stop_rules)
    except ValueError:
        return []


def _corpus_sources() -> list[str]:
    """全部已登记语料 (ROLE_SOURCES + MOBILE_ROLE_SOURCES 去重, 保序)。

    注意不能 `{**ROLE_SOURCES, **MOBILE_ROLE_SOURCES}` —— 两者键有重叠 (surface/
    injection/auth/file/business/verification 等角色同时出现在移动端追加表里),
    合并会**用移动端的单条来源覆盖掉该角色的完整来源**, 静默丢掉大部分语料。
    """
    seen: dict[str, None] = {}
    for mapping in (ROLE_SOURCES, MOBILE_ROLE_SOURCES):
        for sources in mapping.values():
            for source in sources:
                seen.setdefault(source, None)
    return list(seen)


def all_doc_meta() -> dict[str, KnowledgeMeta]:
    out: dict[str, KnowledgeMeta] = {}
    for source in _corpus_sources():
        try:
            out[source] = doc_meta(source)
        except ValueError:
            continue
    return out


def by_tech_stack(tech: str) -> list[KnowledgeMeta]:
    """检测到某技术栈时该自动装载的知识 (tech 归一化后子串匹配)。"""
    needle = (tech or "").strip().lower()
    if not needle:
        return []
    hits = []
    for meta in all_doc_meta().values():
        if any(needle in item.lower() or item.lower() in needle for item in meta.tech_stack):
            hits.append(meta)
    return hits


def by_cwe(cwe: str) -> list[KnowledgeMeta]:
    needle = (cwe or "").strip().upper()
    if not needle:
        return []
    return [m for m in all_doc_meta().values() if needle in {c.upper() for c in m.cwe_ids}]


def chains_with(source: str) -> list[dict]:
    """知识级攻击链: 该文档可链到的下游知识 (含升级理由)。

    与 guards.CHAIN_RULES 的**发现级**攻击链是两件事: 这里描述"知识上能怎么接",
    用于计划阶段提示方向; 那里描述"已证实的两个发现能怎么连", 用于收尾。
    """
    meta = doc_meta(source)
    out = []
    for slug in meta.chains_with:
        target = VULN_SLUGS.get(slug)
        out.append({"slug": slug, "source": target,
                    "reason": meta.severity_boost.get(slug, "")})
    return out


def knowledge_hints(technologies: list[dict], *, limit: int = 6) -> list[dict]:
    """按当前攻击面的技术栈给出"该往哪打"的知识提示 (投影用)。

    technologies 形如 [{"name": ..., "version": ...}]; 命中技术栈的知识文档连同
    它的 whenToUse / 攻击链方向一起返回 —— 这正是"计划靠 LLM 想、容易漏方向"的解药。
    """
    out: list[dict] = []
    seen: set[str] = set()
    for tech in technologies or []:
        name = str(tech.get("name") or "").strip()
        if not name:
            continue
        for meta in by_tech_stack(name):
            if meta.source in seen:
                continue
            seen.add(meta.source)
            chains = [c for c in chains_with(meta.source) if c["source"]]
            out.append({
                "source": meta.source, "matched_tech": name,
                "when_to_use": meta.when_to_use,
                "chains_with": [{"slug": c["slug"], "source": c["source"],
                                 "reason": c["reason"]} for c in chains[:4]],
                "stop_conditions": list(meta.stop_conditions[:2]),
            })
    out.sort(key=lambda item: (item["source"], item["matched_tech"]))
    return out[:limit]


# ---- 1. 角色 → 知识清单 ------------------------------------------------------

# 与 上游平台 的 ROLE_SOURCES 逐条对齐（语料同源同名）。Rangers 自己的角色
# (recon/planner/completeness) 按同一思路补了最小必要集合，并在注释里说明理由。
ROLE_SOURCES: dict[str, tuple[str, ...]] = {
    "pentest_auto": ("methodology/recon-fingerprints.md", "methodology/http-protocol.md",
                     "methodology/waf-bypass.md", "methodology/version-fingerprints.md"),
    "surface-agent": ("methodology/recon-fingerprints.md", "methodology/http-protocol.md",
                      "methodology/version-fingerprints.md",
                      "methodology/client-file-business.md"),
    # Rangers 特有: recon-agent 做的是被动测绘 + 指纹 + JS 分析, 与 pentest_auto 同源
    "recon-agent": ("methodology/recon-fingerprints.md", "methodology/http-protocol.md",
                    "methodology/version-fingerprints.md"),
    "planner-agent": ("methodology/business-logic-scenarios.md",
                      "methodology/knowledge-records.md",
                      "methodology/hypothesis-disproof-discipline.md"),
    "injection-agent": ("knowledge/01-sql-injection.md", "knowledge/02-xss.md",
                        "knowledge/03-ssti.md", "knowledge/04-command-injection.md",
                        "knowledge/05-ssrf.md", "knowledge/15-prompt-injection.md",
                        "methodology/injection-server.md",
                        "methodology/waf-bypass.md", "methodology/ssrf-lateral-cloud.md",
                        "methodology/chain-correlation.md", "methodology/xss-waf-bypass.md",
                        "methodology/ssti-waf-bypass.md", "methodology/cmdi-waf-bypass.md",
                        "methodology/xxe-waf-bypass.md", "methodology/lfi-waf-bypass.md",
                        "methodology/php-code-audit.md", "methodology/java-code-audit.md",
                        "methodology/container-escape.md",
                        "methodology/hypothesis-disproof-discipline.md"),
    "auth-agent": ("knowledge/09-auth.md", "knowledge/11-idor.md", "knowledge/12-csrf.md",
                   "methodology/api-authz.md", "methodology/dual-session-differential.md",
                   "methodology/csrf-waf-bypass.md", "methodology/default-credentials.md",
                   "methodology/hypothesis-disproof-discipline.md"),
    "file-agent": ("knowledge/06-xxe.md", "knowledge/07-path-traversal.md",
                   "knowledge/08-file-upload.md", "knowledge/10-deserialization.md",
                   "knowledge/13-info-disclosure.md", "methodology/client-file-business.md",
                   "methodology/upload-waf-bypass.md", "methodology/php-deserialization.md",
                   "methodology/hypothesis-disproof-discipline.md"),
    "business-agent": ("methodology/client-file-business.md",
                       "methodology/business-logic-scenarios.md",
                       "methodology/hypothesis-disproof-discipline.md"),
    "verification-agent": ("methodology/http-protocol.md",
                           "methodology/verification-multi-evidence.md",
                           "methodology/hypothesis-disproof-discipline.md"),
    "correlation-agent": ("methodology/chain-correlation.md",),
    "free-attack-agent": ("methodology/freeattack-templates.md",
                          "methodology/chain-correlation.md",
                          "methodology/container-escape.md",
                          "methodology/hypothesis-disproof-discipline.md"),
    # Rangers 特有: completeness 决定"缺口算不算缺口", 需要证伪纪律
    "completeness-agent": ("methodology/hypothesis-disproof-discipline.md",
                           "methodology/knowledge-records.md"),
    # report-agent 不在映射里 → 永远 ready (它只做排版, 不主动测试)
}

# 移动端平台追加的 Android 安全模型 (Web 平台不加)。
MOBILE_ROLE_SOURCES: dict[str, tuple[str, ...]] = {
    "surface-agent": ("knowledge/14-mobile-android.md",),
    "injection-agent": ("knowledge/14-mobile-android.md",),
    "auth-agent": ("knowledge/14-mobile-android.md",),
    "file-agent": ("knowledge/14-mobile-android.md",),
    "business-agent": ("knowledge/14-mobile-android.md",),
    "poc-agent": ("knowledge/14-mobile-android.md",),
    "verification-agent": ("methodology/mobile-dynamic-validation.md",),
}


def _pack_installed(source: str) -> bool:
    """这个来源所属的知识包**装了吗**(哪怕具体文件缺失)。"""
    try:
        from rangers.core import knowledge_packs as kp
        pack = kp.pack_of(source)
        for _origin, root in kp._roots():
            if pack == kp.CORE_PACK:
                if (root / source).parent == root:
                    return True
            elif (root / pack).is_dir():
                return True
    except Exception:
        pass
    return False


def _base_sources(role: str, platform: str = "web") -> tuple[str, ...]:
    """内置清单里的可读来源。

    过滤规则很重要:
    - 包**没装**(开源版没有 knowledge/) → 跳过, 否则门禁永远 ready=False;
    - 包装了但**文件缺失** → 保留, 让 prepare/read 报错(语料漂移必须吵, 不能少读一篇)。
    """
    base = ROLE_SOURCES.get(role, ())
    sources = base if platform != "mobile" else base + MOBILE_ROLE_SOURCES.get(role, ())
    try:
        from rangers.core.knowledge_packs import is_enabled
        return tuple(s for s in sources
                     # 保留条件: 文件在, 或包已装(缺失就该报错); 包没装才静默跳过
                     if is_enabled(s) and (source_exists(s) or _pack_installed(s)))
    except Exception:
        return tuple(sources)


def _pack_files(pack: str) -> list[str]:
    """知识包目录里的全部 md(用户目录优先, 内置兜底)。"""
    try:
        from rangers.core import knowledge_packs as kp
    except Exception:
        return []
    out: list[str] = []
    for _origin, root in kp._roots():
        directory = root / pack
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*.md")):
            rel = f"{pack}/{path.relative_to(directory).as_posix()}"
            if rel not in out:
                out.append(rel)
    return out


def extra_sources(role: str, platform: str = "web") -> tuple[str, ...]:
    """这个 Agent **在 Agent 库里勾选**的知识包对应的文件。

    配置在 `agents.json`(内置角色写 overrides), 不靠知识包里自我声明 ——
    "哪个知识库给谁用"在编辑界面一眼可见, 也方便给内置流程角色挂包。
    """
    try:
        from rangers.core.agents import agent_for_role
        spec = agent_for_role(role)
    except Exception:
        return ()
    out: list[str] = []
    for pack in spec.get("knowledge_packs") or []:
        for source in _pack_files(str(pack)):
            if source not in out:
                out.append(source)
    return tuple(out)


def required_sources_for(role: str, platform: str = "web") -> tuple[str, ...]:
    """**门禁**要看的清单: 内置清单 + 用户包里声明 required=true 的文件。"""
    base = _base_sources(role, platform)
    try:
        from rangers.core.agents import agent_for_role
        spec = agent_for_role(role)
        extra = extra_sources(role, platform) if spec.get("knowledge_required") else ()
    except Exception:
        extra = ()
    return base + tuple(extra)


def role_sources_for(role: str, platform: str = "web") -> tuple[str, ...]:
    """该角色在该平台上要求的知识清单 (已剔除被禁用的知识包)。

    这里是"可读性"的唯一收口: 菜单、三级读取、readiness 门禁都走它,
    禁用一个包 = 这些来源同时从清单里消失, 不会出现"菜单没了但门禁还要求读"。
    """
    # 可读清单 = 内置(存在且未禁用) + 用户包装了 applies_to 的
    return _base_sources(role, platform) + extra_sources(role, platform)


# ---- 3. 节树 / 定位 / 相邻 ----------------------------------------------------

HEADER_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


@dataclass(frozen=True)
class Section:
    id: str
    title: str
    level: int
    start: int        # 1-based 含
    end: int          # 1-based 不含 (下一节起始或文件末)


def parse_sections(content: str) -> list[Section]:
    """按标题切节；文件开头有内容时补一个 `preamble` 节。"""
    lines = content.replace("\r\n", "\n").split("\n")
    sections: list[Section] = []
    used: set[str] = set()
    open_start: int | None = None
    for index, line in enumerate(lines):
        match = HEADER_RE.match(line)
        if not match:
            continue
        if sections:
            previous = sections[-1]
            sections[-1] = Section(previous.id, previous.title, previous.level,
                                   previous.start, index + 1)
        sections.append(Section(_section_id(match.group(2), used), match.group(2),
                                len(match.group(1)), index + 1, len(lines) + 1))
        open_start = index + 1
    first_start = sections[0].start if sections else 1
    if first_start > 1 and any(line.strip() for line in lines[:first_start - 1]):
        sections.insert(0, Section("preamble", "(文件前言)", 0, 1, first_start))
    del open_start
    return sections


def _section_id(title: str, used: set[str]) -> str:
    """编号优先 (1.2 → `1.2`)，否则 slug；重名加 `-2`。"""
    numbered = re.match(r"^([\d.]+)\s*", title)
    base = numbered.group(1).rstrip(".") if numbered else ""
    if not base:
        base = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    if not base:
        base = "sec"
    candidate = base
    counter = 2
    while candidate in used:
        candidate = f"{base}-{counter}"
        counter += 1
    used.add(candidate)
    return candidate


def find_section(sections: list[Section], query: str) -> Section | None:
    """精确 id → 标题子串（**优先最深**）→ id 子串。

    标题查询通常指子节而不是它的父容器（父节正文往往只有标题本身），所以按
    "层级更深、篇幅更短"排序取第一个。
    """
    needle = (query or "").strip().lower()
    if not needle:
        return None
    exact = next((s for s in sections if s.id == query.strip()), None)
    if exact:
        return exact
    by_title = [s for s in sections if needle in s.title.lower()]
    if by_title:
        by_title.sort(key=lambda s: (-s.level, (s.end - s.start)))
        return by_title[0]
    return next((s for s in sections if needle in s.id.lower()), None)


def related_sections(sections: list[Section], index: int,
                     *, before: int = 3, after: int = 5) -> list[dict]:
    """相邻节菜单（前 3 后 5）：语料按技术族相邻排列，"这招不行就试这些"。"""
    out: list[dict] = []
    for offset in range(1, before + 1):
        if index - offset >= 0:
            item = sections[index - offset]
            out.insert(0, {"id": item.id, "title": item.title})
    for offset in range(1, after + 1):
        if index + offset < len(sections):
            item = sections[index + offset]
            out.append({"id": item.id, "title": item.title})
    return out


# ---- 2/3. 索引 / 菜单 / 三级读取 ---------------------------------------------

def _knowledge_roots() -> list:
    """用户自备目录优先, 内置 references 兜底(开源版只有后者)。"""
    roots = []
    try:
        from rangers.core.frozen import user_knowledge_dir
        user = user_knowledge_dir()
        if user.is_dir():
            roots.append(user)
    except Exception:
        pass
    roots.append(references_dir())
    return roots


def source_exists(source: str) -> bool:
    try:
        _source_path(source)
        return True
    except ValueError:
        return False


def _source_path(source: str) -> Path:
    escaped = False
    for root in _knowledge_roots():
        root = root.resolve()
        target = (root / source).resolve()
        if not target.is_relative_to(root):
            escaped = True
            continue
        if target.is_file():
            return target
    if escaped and not any((r.resolve() / source).is_file() for r in _knowledge_roots()):
        raise ValueError(f"知识路径越界: {source}")
    raise ValueError(
        f"知识文件不存在: {source}（内置 references/ 没有的话，"
        "请把它装到 ~/.rangers/knowledge/ 或用 RANGERS_KNOWLEDGE_DIR 指定）")


def _read_raw(source: str) -> str:
    return _source_path(source).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


def _read_text(source: str) -> str:
    """正文 (已剥离 frontmatter 元数据块)。

    节树/行号/三级读取全部基于正文 —— frontmatter 是机读索引, 不该混进语料正文,
    否则会给每篇文件凭空造出一个 preamble 节, 并把行号整体下移。
    """
    return split_frontmatter(_read_raw(source))[1]


def _first_heading(content: str, fallback: str) -> str:
    match = re.search(r"^#\s+(.+)$", content, re.M)
    return (match.group(1).strip()[:80] if match else fallback)


def role_knowledge_index(role: str, platform: str = "web") -> list[dict]:
    """该角色可用知识索引: 路径 + 首标题 + 行数 + 节数（不做全文读取）。"""
    out = []
    for source in role_sources_for(role, platform):
        try:
            content = _read_text(source)
        except ValueError:
            out.append({"source": source, "title": source, "lines": 0, "sections": 0,
                        "missing": True})
            continue
        out.append({"source": source, "title": _first_heading(content, source),
                    "lines": len(content.split("\n")),
                    "sections": len(parse_sections(content)), "missing": False})
    return out


def all_sources() -> tuple[str, ...]:
    """全部可读来源: 各角色内置清单的并集 + 用户包里的所有 md。"""
    seen: list[str] = []
    for role in ROLE_SOURCES:
        for source in _base_sources(role):
            if source not in seen:
                seen.append(source)
    try:
        from rangers.core import knowledge_packs as kp
        for origin, root in kp._roots():
            if origin != "user" or not root.is_dir():
                continue
            for entry in sorted(root.iterdir()):
                if not entry.is_dir() or entry.name.startswith("."):
                    continue
                if not kp.is_enabled(f"{entry.name}/x"):
                    continue
                for path in sorted(entry.rglob("*.md")):
                    rel = f"{entry.name}/{path.relative_to(entry).as_posix()}"
                    if rel not in seen:
                        seen.append(rel)
    except Exception:
        pass
    return tuple(seen)


def search_knowledge(query: str, *, role: str | None = None, platform: str = "web",
                     limit: int = 8, snippet_chars: int = 200) -> dict:
    """按关键词在可用知识里检索, 只回"命中片段 + 位置", 不回全文。

    这是 agent 找知识的第一入口: 先搜定位到"哪篇的哪一节", 再 knowledge_read 读单节。
    直接读整篇是 10-20KB; 搜索一次通常 1-2KB。
    """
    terms = [t for t in re.split(r"\s+", str(query or "").strip().lower()) if t]
    if not terms:
        raise ValueError("查询不能为空")
    sources = role_sources_for(role, platform) if role else all_sources()
    hits: list[dict] = []
    scanned = 0
    for source in sources:
        try:
            content = _read_text(source)
        except ValueError:
            continue
        scanned += 1
        sections = parse_sections(content)
        if not sections:
            blocks = [(1, len(content.split("\n")), "", content)]
        else:
            lines = content.split("\n")
            blocks = [(item.start, item.end - 1, item.title,
                       "\n".join(lines[max(0, item.start - 1): item.end])) for item in sections]
        for start, end, title, body in blocks:
            low = body.lower()
            score = 0
            for term in terms:
                score += low.count(term)
                if term in title.lower():
                    score += 3 * low.count(term) + 3
            if score <= 0:
                continue
            pos = min((low.find(t) for t in terms if low.find(t) >= 0), default=0)
            snippet = " ".join(body[max(0, pos - 60): pos + snippet_chars].split())
            hits.append({"source": source, "section": title or "(整篇)",
                         "lines": [start, end], "score": score, "snippet": snippet})
    hits.sort(key=lambda h: -h["score"])
    top = hits[:max(1, min(int(limit or 8), 20))]
    return {"query": query, "scanned_sources": scanned, "matched": len(hits),
            "hits": top,
            "hint": "定位到条目后用 knowledge_read(source, section=<标题或 id>) 读正文"}


def knowledge_menu(role: str, platform: str = "web") -> str:
    """内联进提示词的"可用知识"菜单（参考上游实现 的 knowledgeMenuSection）。"""
    index = [entry for entry in role_knowledge_index(role, platform)]
    if not index:
        return ""
    lines = [f"- {entry['source']} — {entry['title']} ({entry['lines']} 行, "
             f"{entry['sections']} 节)" + ("  ⚠ 缺失" if entry.get("missing") else "")
             for entry in index]
    return ("\n## 可用知识 (按需用 knowledge_read 三级渐进读取, 勿一次全量)\n"
            + "\n".join(lines))


def read_role_knowledge(role: str, source: str | None = None, section: str | None = None,
                        *, full: bool = False, platform: str = "web",
                        compact: bool = False) -> dict:
    """三级渐进读取：索引 → 节树 → 单节正文（`full` 为整篇逃生舱）。

    返回 `{"level": "index"|"tree"|"body", ...}`；参数不合法直接抛 ValueError
    （宁可报错也不要静默给全文 —— 那是把 176KB 塞进上下文的开始）。

    `compact=True` 时剥掉修复/参考/检查清单段落 (§6.2): 进攻方不需要加固建议,
    那部分纯占 token。只作用于正文, 不改节树 (节树仍按原文行号给)。
    """
    available = role_sources_for(role, platform)
    if not available:
        raise ValueError(f"角色 {role} 没有配置知识来源")
    if source is None:
        if section:
            raise ValueError("读取单节时必须提供 source")
        return {"level": "index", "role": role,
                "entries": role_knowledge_index(role, platform),
                "hint": "下一步: knowledge_read(source=...) 取该文件的节树"}
    if source not in available:
        # 结构化规则 (knowledge-records/*.json) 允许按需读全文: 它是知识资产的一部分,
        # 且任务目标里会指到具体某条规则。
        if not (source or "").startswith(f"{RECORDS_SUBDIR}/"):
            raise ValueError(f"{role} 的知识清单里没有 {source}; 可用: {list(available)}")
    content = _read_text(source)
    if section and full:
        raise ValueError("section 与 full 互斥")
    if full:
        text = strip_defensive_sections(content) if compact else content
        return {"level": "body", "source": source, "full": True,
                "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                "lines": len(content.split("\n")), "text": text,
                **({"compact": True} if compact else {})}
    sections = parse_sections(content)
    if section is None:
        return {"level": "tree", "source": source, "lines": len(content.split("\n")),
                "sections": [{"id": s.id, "title": s.title, "level": s.level,
                              "lines": [s.start, s.end - 1]} for s in sections],
                "hint": "下一步: knowledge_read(source=..., section=<id 或标题子串>)"}
    match = find_section(sections, section)
    if match is None:
        raise ValueError(f"找不到小节: {section}; 可用: {[s.id for s in sections][:20]}")
    lines = content.split("\n")
    body = "\n".join(lines[match.start - 1:match.end - 1])
    if compact:
        body = strip_defensive_sections(body)
    return {"level": "body", "source": source, "section": {"id": match.id, "title": match.title,
                                                           "lines": [match.start, match.end - 1]},
            "text": body, "related": related_sections(sections, sections.index(match)),
            "hint": "这一节不适用/失败时, 按 related 里的相邻节继续 (语料按技术族相邻排列)"}


# ---- 4. readiness 门禁 -------------------------------------------------------

def prepare_role_knowledge(repo, role: str, platform: str | None = None) -> dict:
    """加载该角色要求的全部知识并记录 sha256 → readiness 记录。

    文件缺失**直接抛错**（而不是悄悄少读一篇）：语料漂移必须立刻可见。
    """
    platform = platform or platform_of(repo)
    sources = role_sources_for(role, platform)
    if not sources:
        return {"role": role, "result": "not-required", "loaded": [], "required": []}
    loaded: list[tuple[str, str]] = []
    for source in sources:
        path = _source_path(source)          # 缺失 → ValueError
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        loaded.append((source, digest))
    result = "ready"
    repo.record_knowledge_readiness(role, loaded, result=result)
    repo.add_event("knowledge.prepared", {"role": role, "platform": platform,
                                          "sources": [s for s, _ in loaded]})
    return {"role": role, "result": result, "platform": platform,
            "loaded": [{"source": source, "sha256": digest[:16]} for source, digest in loaded],
            "required": list(sources)}


def current_role(repo) -> str:
    """当前该按哪个角色读知识: 与 task_next 完全同一个判定 (dag.next_task)。

    上游平台 是按"当前任务的角色"给菜单的 (agents.ts 里 task.role), 这里保持同一语义:
    读到的知识必须和手上这件活对得上, 否则菜单就是装饰。

    以前优先返回**任意阶段**已认领任务的角色 —— 阶段被 reopen 回到前面后, 后续阶段
    残留的 claimed (如 completeness-001) 会一直覆盖真实任务角色, 导致
    "task_next 要 auth-agent 知识, knowledge_prepare 却只加载 completeness-agent" 的死循环。
    """
    from rangers.core import dag
    task = dag.next_task(repo)
    if task is not None and task["role"]:
        return task["role"]
    # 没有待办任务 (自由测试/流程已闭合): 沿用最近认领过的角色, 否则被动集
    for task in repo.list_tasks():
        if task["status"] == "claimed" and task["role"]:
            return task["role"]
    return "pentest_auto"


def platform_of(repo) -> str:
    try:
        run = repo.get_run()
        return (run["platform"] if run and run["platform"] else "web")
    except Exception:
        return "web"


def readiness_report(repo, role: str | None = None) -> dict:
    """readiness 总览（对应 上游平台 的 `pentest knowledge status`）。"""
    loaded = {(row["role"], row["source_path"]): row for row in repo.knowledge_readiness()}
    checks = {row["role"]: row for row in repo.knowledge_checks()}
    roles = [role] if role else sorted(set(ROLE_SOURCES) | set(MOBILE_ROLE_SOURCES))
    out = []
    for name in roles:
        required = role_sources_for(name, platform_of(repo))
        have = [s for s in required if (name, s) in loaded]
        out.append({"role": name, "required": list(required), "loaded": have,
                    "missing": [s for s in required if s not in have],
                    "ready": is_role_ready(repo, name),
                    "checked_at": checks[name]["checked_at"] if name in checks else None})
    return {"platform": platform_of(repo), "roles": out}


def is_role_ready(repo, role: str, platform: str | None = None) -> bool:
    """未配置知识的角色恒为 ready（如 report-agent）；配置了就必须全部加载过。"""
    required = required_sources_for(role, platform or platform_of(repo))
    if not required:
        return True
    loaded = {row["source_path"] for row in repo.knowledge_readiness(role=role)}
    return all(source in loaded for source in required)


def assert_role_knowledge_ready(repo, role: str, platform: str | None = None) -> None:
    """未准备 → 抛错阻止主动测试（对应 上游平台 的 assertTaskKnowledgeReady）。"""
    if is_role_ready(repo, role, platform):
        return
    required = required_sources_for(role, platform or platform_of(repo))
    loaded = {row["source_path"] for row in repo.knowledge_readiness(role=role)}
    missing = [source for source in required if source not in loaded]
    raise ValueError(
        f"{role} 的知识未准备, 不许开始主动测试。缺: {missing}。"
        f"先用 knowledge_prepare 加载, 再 knowledge_read 读对应小节"
    )


def validate_knowledge() -> list[dict]:
    """语料资产校验 (供 CLI/CI 用): 返回 [{code, target, message}]; 空列表 = 全过。

    检查四件事, 都是"配了但坏了"这类静默故障的高发点:
    1. ROLE_SOURCES / MOBILE_ROLE_SOURCES 里每一篇文件都真实存在 (缺一篇 = 某角色永远
       readiness 不过, 门禁会把流程卡死, 但报错点离病根很远);
    2. 每篇文件可读且能切出**至少一个节** (空文件/纯二进制 = 注入进去等于没注入);
    3. 每篇文件带**合规 frontmatter** (§6.2): 四类索引 + 触发/退出契约字段齐全且类型正确
       (加了不填等于没加 —— 缺字段的索引查不到, 等于没有);
    4. knowledge-records/*.json 全部可解析 (坏一条 load_records 直接抛错, 提前发现)。
    """
    errors: list[dict] = []
    mapped: dict[str, set[str]] = {}
    for mapping in (ROLE_SOURCES, MOBILE_ROLE_SOURCES):
        for role, sources in mapping.items():
            for source in sources:
                mapped.setdefault(source, set()).add(role)
    for source, roles in sorted(mapped.items()):
        who = ", ".join(sorted(roles))
        try:
            path = _source_path(source)
        except ValueError:
            errors.append({"code": "source-missing", "target": source,
                           "message": f"文件不存在 (角色: {who})"})
            continue
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append({"code": "source-unreadable", "target": source,
                           "message": f"读取失败: {exc}"})
            continue
        try:
            meta, body = split_frontmatter(raw)
        except ValueError as exc:
            errors.append({"code": "source-bad-frontmatter", "target": source,
                           "message": str(exc)})
            meta, body = {}, raw
        errors.extend(_frontmatter_errors(source, meta))
        errors.extend(_stop_rule_technique_errors(source, meta))
        if not parse_sections(body):
            errors.append({"code": "source-empty", "target": source,
                           "message": "切不出任何节 (空文件或非 Markdown)"})
    try:
        load_records()
    except ValueError as exc:
        errors.append({"code": "records-invalid", "target": RECORDS_SUBDIR,
                       "message": str(exc)})
    return errors


def _frontmatter_errors(source: str, meta: dict) -> list[dict]:
    """单篇 frontmatter 的字段完整性/类型检查 (缺一项报一条)。"""
    out: list[dict] = []
    if not meta:
        return [{"code": "source-no-frontmatter", "target": source,
                 "message": "缺 frontmatter (四类索引 + 触发/退出契约); "
                            "用 tools/apply_knowledge_frontmatter.py 补"}]
    missing = [key for key in FRONTMATTER_REQUIRED if key not in meta]
    if missing:
        out.append({"code": "source-frontmatter-incomplete", "target": source,
                    "message": f"frontmatter 缺字段: {missing}"})
        return out
    for key in ("tech_stack", "cwe_ids", "chains_with", "preconditions",
                "procedure", "stopConditions"):
        if not isinstance(meta[key], list):
            out.append({"code": "source-frontmatter-type", "target": source,
                        "message": f"{key} 必须是数组"})
    if not isinstance(meta["severity_boost"], dict):
        out.append({"code": "source-frontmatter-type", "target": source,
                    "message": "severity_boost 必须是映射"})
    if not str(meta["whenToUse"]).strip():
        out.append({"code": "source-frontmatter-empty", "target": source,
                    "message": "whenToUse 不能为空"})
    for key in ("tech_stack", "procedure", "stopConditions"):
        if isinstance(meta[key], list) and not meta[key]:
            out.append({"code": "source-frontmatter-empty", "target": source,
                        "message": f"{key} 不能为空 (加了不填等于没加)"})
    out.extend(_stop_condition_errors(source, meta.get("stopConditions")))
    return out


def _stop_condition_errors(source: str, value) -> list[dict]:
    """结构化停测条件条目的类型/取值检查 (字符串提示条目放行)。"""
    out: list[dict] = []
    items = value if isinstance(value, (list, tuple)) else []
    for index, item in enumerate(items, 1):
        if isinstance(item, str):
            continue
        if not isinstance(item, dict):
            out.append({"code": "source-stop-condition-type", "target": source,
                        "message": f"stopConditions 第 {index} 条必须是字符串或映射"})
            continue
        if not str(item.get("reason") or item.get("when") or "").strip():
            out.append({"code": "source-stop-condition-reason", "target": source,
                        "message": f"stopConditions 第 {index} 条缺 reason (无理由的豁免不可审计)"})
        if "techniques" in item and not isinstance(item["techniques"], list):
            out.append({"code": "source-stop-condition-type", "target": source,
                        "message": f"stopConditions 第 {index} 条的 techniques 必须是数组"})
        accept = item.get("accept")
        if accept is not None:
            if not isinstance(accept, list) or not accept:
                out.append({"code": "source-stop-condition-type", "target": source,
                            "message": f"stopConditions 第 {index} 条的 accept 必须是非空数组"})
            elif not set(str(a) for a in accept) <= set(STOP_ACCEPT_RESULTS):
                out.append({"code": "source-stop-condition-accept", "target": source,
                            "message": f"stopConditions 第 {index} 条 accept 只能取 "
                                       f"{list(STOP_ACCEPT_RESULTS)} (blocked 不算充分处理)"})
    return out


def _slug_for_source(source: str) -> str | None:
    """知识文件 → 漏洞类 slug (VULN_SLUGS 的反查; 无映射返回 None)。"""
    for slug, path in VULN_SLUGS.items():
        if path == source:
            return slug
    return None


def _stop_rule_technique_errors(source: str, meta: dict) -> list[dict]:
    """结构化停测条件引用的技术名必须在该类阶梯里 —— 挡住"改了阶梯忘了改停测条件"。

    引用了不存在技术的规则是**静默失效**的 (它永远不会命中任何台账), 比报错更危险。
    """
    vuln_class = _slug_for_source(source)
    if not vuln_class:
        return []
    try:
        from rangers.tools.payloadgen import ladder
        known = {technique for technique, _ in ladder(vuln_class)}
    except Exception:
        return []
    _, rules = parse_stop_conditions(meta.get("stopConditions"))
    out: list[dict] = []
    for rule in rules:
        unknown = [technique for technique in rule.techniques if technique not in known]
        if unknown:
            out.append({"code": "source-stop-condition-unknown-technique", "target": source,
                        "message": f"停测条件引用了 {vuln_class} 阶梯里不存在的技术: {unknown}"})
    return out


# ---- 5. 结构化规则 → 自动派生任务 (参考上游实现) -----------------------------
#
# references/knowledge-records/*.json 每条 = 一个漏洞模式的机读版:
#   signals   : 攻击面匹配规则 (required 缺一个就不适用 / excluding 命中即排除 / supporting 加分)
#   products  : 产品 + 版本区间 (有则按版本判定)
#   validation: 怎么验证 (role / strategy / risk / 只读检查 / 控制值 / 受控 payload / 期望标记)
# 命中 → 派生任务, 目标里写清"读哪篇知识、验证步骤、证伪条件是什么"。
# 上游平台 对应实现: knowledge.ts 的 matchKnowledgeRecord / generateKnowledgeTasks。

RECORDS_SUBDIR = "knowledge-records"
REQUIRED_RECORD_KEYS = ("schemaVersion", "id", "title", "signals", "validation")

# 规则 id → Rangers **已实现**的漏洞类 (CLASS_TO_ROLE 里有执行器的)。只有这些才可能与
# planner 的 plan 项重叠, 需要"挂到已有项"去重; 其余类 (ssrf/jwt/nosql/请求走私/…) 没有
# 执行器, 只派生"AI 手测"任务 —— 给它们建 plan 项会造出**没人能执行的永久缺口**
# (iter_role_items 按 CLASS_TO_ROLE 派活, 没有映射就没人认领)。
RECORD_CLASS: dict[str, str] = {
    "lfi-path-params": "lfi",
    "upload-insecure": "upload",
    "api-object-id-bola": "idor",
    "auth-bypass-403-route": "auth",
    "default-credential-login": "auth",
    "xss-reflected-params": "xss",
    "biz-coupon-abuse": "business-logic",
    "biz-price-tamper": "business-logic",
    "biz-workflow-skip": "business-logic",
    "scm-metadata-leak": "information-disclosure",
    "spring-actuator-info-disclosure": "information-disclosure",
}


def records_dir() -> Path:
    """结构化规则目录: 用户自备优先, 内置兜底(开源版不带规则时返回内置空目录)。"""
    for root in _knowledge_roots():
        candidate = root / RECORDS_SUBDIR
        if candidate.is_dir():
            return candidate
    return references_dir() / RECORDS_SUBDIR


def load_records(directory: Path | None = None) -> list[dict]:
    """读全部结构化规则; 坏一条立刻抛错 —— 规则是资产, 静默跳过等于悄悄少测。"""
    root = Path(directory) if directory else records_dir()
    if not root.is_dir():
        return []
    out: list[dict] = []
    for path in sorted(root.glob("*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"结构化规则解析失败 {path.name}: {exc}") from exc
        missing = [key for key in REQUIRED_RECORD_KEYS if key not in record]
        if missing:
            raise ValueError(f"结构化规则缺字段 {path.name}: {missing}")
        validation = record.get("validation") or {}
        for key in ("role", "strategy"):
            if not validation.get(key):
                raise ValueError(f"结构化规则 {path.name} 的 validation 缺 {key}")
        if not isinstance(record.get("signals"), list):
            raise ValueError(f"结构化规则 {path.name} 的 signals 必须是数组")
        record["_source"] = f"{RECORDS_SUBDIR}/{path.name}"
        out.append(record)
    return out


def node_attrs(node) -> dict:
    try:
        raw = node["attrs_json"]
    except (KeyError, IndexError, TypeError):
        return {}
    try:
        return json.loads(raw or "{}")
    except (ValueError, TypeError):
        return {}


def _node_value(node) -> str:
    attrs = node_attrs(node)
    if node["kind"] == "parameter":
        return attrs.get("name") or ""
    if node["kind"] == "route":
        return attrs.get("path") or node["url"] or ""
    return attrs.get("name") or node["url"] or ""


def _normalize_text(value: str) -> str:
    return re.sub(r"[\s_-]+", " ", (value or "").strip().lower())


def text_matches(value: str, pattern: str, operator: str = "contains") -> bool:
    left, right = _normalize_text(value), _normalize_text(pattern)
    if not right:
        return False
    if operator == "equals":
        return left == right
    if operator == "prefix":
        return left.startswith(right)
    return right in left


def signal_matches(signal: dict, node) -> bool:
    """kind 必须一致, pattern 与节点值归一化后按 operator 比对。"""
    if signal.get("kind") != node["kind"]:
        return False
    return text_matches(_node_value(node), signal.get("pattern", ""),
                        signal.get("operator") or "contains")


def _version_in_range(observed: str, rng: str) -> bool:
    """支持 `>=x.y.z,<a.b.c` / `>=x` / `<a` 这类区间写法。"""
    def parse(text: str) -> tuple[int, ...]:
        return tuple(int(part) for part in re.findall(r"\d+", text)[:4])

    current = parse(observed)
    if not current:
        return False
    for clause in rng.split(","):
        match = re.match(r"^(>=|<=|>|<|=)?\s*(\d[\d.]*)$", clause.strip())
        if not match:
            continue
        operator, bound = match.group(1) or "=", parse(match.group(2))
        current += (0,) * (len(bound) - len(current))
        bound += (0,) * (len(current) - len(bound))
        if operator == ">=" and not current >= bound:
            return False
        if operator == "<=" and not current <= bound:
            return False
        if operator == ">" and not current > bound:
            return False
        if operator == "<" and not current < bound:
            return False
        if operator == "=" and current != bound:
            return False
    return True


def assess_products(products: list[dict], nodes: list) -> list[dict]:
    """产品 × 版本区间: matched / unknown / mismatch (与 上游平台 同语义)。"""
    out = []
    for product in products or []:
        name = _normalize_text(product.get("name", ""))
        tech = next((node for node in nodes if node["kind"] == "technology"
                     and name and name in _normalize_text(_node_value(node))), None)
        if tech is None:
            out.append({"product": product.get("name"), "version_status": "unknown"})
            continue
        observed = (node_attrs(tech).get("version") or "").strip()
        rng = (product.get("versionRange") or "").strip()
        if not observed or not rng:
            status = "unknown"
        else:
            status = "matched" if _version_in_range(observed, rng) else "mismatch"
        out.append({"product": product.get("name"), "technology": _node_value(tech),
                    "observed_version": observed or None, "version_status": status})
    return out


def match_record(record: dict, nodes: list) -> dict | None:
    """单条规则 × 攻击面 → 命中详情; 不适用返回 None。"""
    signal_hits = []
    score = 0
    for signal in record.get("signals") or []:
        matched = [node for node in nodes if signal_matches(signal, node)]
        mode = signal.get("mode") or "supporting"
        if mode == "required" and not matched:
            return None
        if mode == "excluding" and matched:
            return None
        if matched:
            score += int(signal.get("weight") or 10)
        signal_hits.append({"kind": signal.get("kind"), "pattern": signal.get("pattern"),
                            "mode": mode, "nodes": [n["id"] for n in matched][:5]})
    if not any(item["nodes"] for item in signal_hits):
        return None                      # 一条信号都没落到具体节点上, 不算命中
    products = assess_products(record.get("products") or [], nodes)
    if record.get("products") and (not products
                                   or all(p["version_status"] == "mismatch" for p in products)):
        return None
    validation = record.get("validation") or {}
    return {
        "id": record["id"], "title": record.get("title") or record["id"],
        "source": record.get("_source"), "score": score,
        "role": validation.get("role"), "strategy": validation.get("strategy"),
        "risk": validation.get("risk"), "read_only_check": validation.get("readOnlyCheck"),
        "control_value": validation.get("controlValue"),
        "controlled_payload": validation.get("controlledPayload"),
        "expected_marker": validation.get("expectedMarker"),
        "preconditions": list(record.get("preconditions") or []),
        "cwe": list((record.get("classification") or {}).get("cwe") or []),
        "cve": list((record.get("classification") or {}).get("cve") or []),
        "references": list(record.get("references") or []),
        "matched_nodes": sorted({nid for item in signal_hits for nid in item["nodes"]}),
        "signals": signal_hits, "products": products,
    }


def match_records(repo, *, directory: Path | None = None) -> list[dict]:
    """当前攻击面 × 全部结构化规则 → 命中清单 (按 score 降序)。"""
    nodes = [{"id": n["id"], "kind": n["kind"], "url": n["url"],
              "attrs_json": n["attrs_json"]} for n in repo.list_surface_nodes()]
    out = []
    for record in load_records(directory):
        matched = match_record(record, nodes)
        if matched:
            out.append(matched)
    out.sort(key=lambda item: (-item["score"], item["id"]))
    return out


def task_objective(match: dict) -> str:
    """任务目标 = 参考上游实现 的 generateKnowledgeTasks 措辞 (含证伪纪律)。"""
    identifiers = ", ".join(match["cve"] + match["cwe"]) or "(无 CVE/CWE 标注)"
    parts = [
        f"审阅结构化规则 {match['id']} (匹配分 {match['score']}): {match['title']}",
        f"动手前先读本角色知识: knowledge_prepare() → knowledge_read('{match['source']}', "
        f"full=True) 可看这条规则全文; 参考: {'; '.join(match['references'][:3])}",
        f"分类: {identifiers}。",
        f"验证策略: {match['strategy']} @ 风险 {match['risk']}。",
        f"只读检查步骤: {match['read_only_check']}",
    ]
    if match["control_value"] or match["controlled_payload"] or match["expected_marker"]:
        parts.append(f"控制值: {match['control_value']}; 受控 payload: "
                     f"{match['controlled_payload']}; 期望标记: {match['expected_marker']}。")
    if match["preconditions"]:
        parts.append("前置条件: " + "; ".join(match["preconditions"]) + "。")
    if match["products"]:
        parts.append("产品版本判定: " + "; ".join(
            f"{p.get('product')} {p.get('observed_version') or '?'} → {p['version_status']}"
            for p in match["products"]) + "。")
    parts.append("命中节点: " + ", ".join(match["matched_nodes"][:6]) + "。")
    parts.append("**当成假设对待**: 动手前先说清证伪条件 (什么证据会让它变成死路); "
                 "真出现就把它记成黑板 rejected, 而不是硬报; 结论只能先提 candidate。")
    return " ".join(parts)


def generate_knowledge_tasks(repo, ws: Path, *, directory: Path | None = None,
                             llm_available: bool | None = None) -> dict:
    """把命中的结构化规则变成任务 (参考上游实现 的 generateKnowledgeTasks)。

    三条自制纪律 (Rangers 与 上游平台 的差异, 都是为了不自伤):
    1. **有执行器的类且该节点已有对应 plan 项 → 只挂接不新建** (`task_plan_link`),
       否则同一 node×class 出现两个项, 覆盖台账双份、门禁互相打架;
    2. **没有执行器的类 (ssrf/jwt/nosql/…) 只建任务、不建 plan 项** —— 建了没人能领
       (`iter_role_items` 按 CLASS_TO_ROLE 派活), 会造出永久缺口;
    3. **只在 AI 能干活时建任务**: `llm_available=False` (确定性执行器 / 没配 key) 时
       不建 —— 建了要么卡住流程闭合, 要么被同类内置引擎"顺手跑掉"、摘要里却像真测过
       了走私/SSRF 一样。此时只记事件 + 黑板线索 (同一份证据在 agent 模式也在)。
       注意: `workspace_profile().executor` 判的是**任务类型**而不是**运行模式**,
       所以还需要调用方显式传 `llm_available` (planner 传 `ctx.llm is not None`)。
    """
    from rangers.core.capabilities import workspace_profile
    matches = match_records(repo, directory=directory)
    agent_mode = workspace_profile(ws, repo).executor == "agent"
    if llm_available is False:
        agent_mode = False
    created, linked, skipped = [], [], []
    for match in matches:
        repo.add_event("knowledge.match", {
            "id": match["id"], "score": match["score"], "role": match["role"],
            "strategy": match["strategy"], "nodes": match["matched_nodes"][:6]})
        repo.add_blackboard(
            "knowledge-match",
            f"[{match['role']}/{match['strategy']}] {match['id']} (score {match['score']}) "
            f"命中 {match['matched_nodes'][:3]}: {match['title'][:120]}",
            author="planner-agent")
        if not agent_mode:
            skipped.append(match["id"])
            continue
        task_id = f"knowledge-{match['id']}"
        vuln_class = RECORD_CLASS.get(match["id"])
        node_id = match["matched_nodes"][0] if match["matched_nodes"] else None
        # 角色以**类执行器**为准: 规则里写的是"谁最适合这类验证" (lfi 规则写的是
        # injection-agent), 但 plan 项按 CLASS_TO_ROLE 归 file-agent —— 不统一的话
        # 任务归属、plan 项归属、确定性执行器三者对不上 (还会问错角色的知识)。
        role = match["role"]
        if vuln_class:
            from rangers.core.dag import CLASS_TO_ROLE
            role = CLASS_TO_ROLE.get(vuln_class) or role
        existing_item = (repo.get_plan_item(f"{node_id}#{vuln_class}")
                         if vuln_class and node_id else None)
        if not repo.add_task(task_id, "domain", role,
                             f"知识规则: {match['title'][:80]}",
                             capability=(role or "").removesuffix("-agent") or None):
            continue                       # 任务已存在 (幂等)
        if existing_item is not None:
            _link(repo, task_id, existing_item["id"])
            linked.append(task_id)
        elif vuln_class and node_id:
            from rangers.tools.payloadgen import mandatory_techniques
            new_item = f"{node_id}#{vuln_class}"
            if repo.add_plan_item(new_item, node_id, vuln_class,
                                  depth=mandatory_techniques(vuln_class)):
                _link(repo, task_id, new_item)
        repo.db.execute("UPDATE task SET summary=? WHERE id=?",
                        (task_objective(match)[:4000], task_id))
        repo.db.commit()
        created.append(task_id)
    repo.add_event("knowledge.tasks-generated", {
        "matches": len(matches), "created": len(created), "agent_mode": agent_mode})
    return {"matches": len(matches), "created": created, "linked_to_existing_plan": linked,
            "skipped_deterministic": skipped, "agent_mode": agent_mode}


def _link(repo, task_id: str, item_id: str) -> None:
    repo.db.execute("INSERT OR IGNORE INTO task_plan_link VALUES (?,?)", (task_id, item_id))
    repo.db.commit()
