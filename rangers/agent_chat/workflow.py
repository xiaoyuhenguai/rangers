"""workflow 模式工具: AI 领任务、过门禁、走完 skill 流程 (上游平台 形态)。

循环: task_next 领任务 → 用能力工具干活 (http_request/generate_payloads/
record_ledger/record_finding...) 或 run_builtin 调内置自动化 → task_complete
过出口门禁 → 下一个, 直到全流程闭合。

纪律: 与 run 模式共用同一套 gates (guards.py), agent 无法绕过;
入口门禁拦截时返回原因+前置条件, 出口门禁拦截时任务保持 claimed 必须返工。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from rangers.agents import CAPABILITY_EXECUTORS
from rangers.agents.base import RunContext
from rangers.config import RangersConfig
from rangers.core import dag
from rangers.core import task_service
from rangers.core.completion import item_result
from rangers.core.narrate import narrate_since
from rangers.core.redflags import redflag_summary
from rangers.core.state import StateRepo
from rangers.graph.guards import (
    baseline_gate,
    chainable_combinations,
    check_entry_gates,
    check_exit_gates,
    completeness_gaps,
    coverage_gate,
    knowledge_gate,
    plan_gate,
    recon_gate,
)
from rangers.graph.projection import build_projection, render
from rangers.agent_chat.tools import _cap, _guard

WORKFLOW_PROMPT_TEMPLATE = """你是 Rangers 渗透测试 agent, 以 上游平台 式工作流驱动对 {target} 的授权测试。

(普通交流已被意图路由挡在外面, 到你这里的都是操作意图; 若发现其实只需文字回答, 直接回答。)

# 指令类型 (进入工作循环前先区分)
- 流程指令 ("开始 / 继续 / 走完整流程 / 推进 / 执行下一步 / 跑起来") → 进入下方工作循环。
- 单点测试请求 ("测一下 xx / 看看 xx / 对 xx 做注入") → 只做该测试, 做完汇报结果, 不自动展开全流程。

# 工作区当前状态
{projection}

# 流程 (必须按序走完)
surface → cve → recon → plan → domain (injection/auth/file/business/poc) → completeness → verification → correlation → freeattack → report

# 浏览器交互走查 (信息收集主通道, 不允许只开首页就进 HTTP 阶段)
- 流程开始 / surface / recon, 或需要 获取页面、登录态、功能面 的任务: **浏览器优先, 走完整交互闭环** —
  browse_navigate 打开目标 → browse_snapshot 拿可点目标/表单 → browse_click / browse_fill / browse_key(Enter)
  逐个触发功能点; **每次动作的返回带 triggered=本次触发的请求清单(接口已自动登记攻击面), 据此判断页面状态
  变化并继续**; 沿导航把主要用户功能走完(列表/详情/搜索/分页/表单…), 直到连续两轮 snapshot 无新目标才结束;
  担心手动点漏页时用 browse_walk(max_pages) 做确定性同源 BFS 走查兜底;
  危险项(注销/退出/删除/重置/支付 与 /logout /delete /reset /payment /transfer)一律跳过;
  点击不到的隐藏/静态路径提示 dirsearch, 不假装覆盖。
- 缺浏览器/凭据等外部条件时如实置 blocked 并写明缺什么, 不要假装已经浏览过。

# 门禁被拦 → 对应的解法 (不要反复重试同一动作)
被拦是**有解法的**, 按下面这条对照表做, 而不是换个参数重试:

- 报告门禁 "Unverified findings" / 发现停在 candidate:
  发现必须由 verification 阶段**独立重放**得出终态。需要结构化确认时用
  `finding_validate(finding_id, technique, evidence)`:
    · sqli 报错注入: 至少 2 组 pairs, 每对是 [基线 traffic_id, 探针 traffic_id],
      外加 parameter / location / control_value (基线参数值) /
      probe_value (真正注入了 SQL 元字符的变体) —— 两个请求必须**只差这一个参数**;
    · sqli 布尔盲注: 另需 result_pointer (JSON 路径) + 至少 3 组成对 + reference_traffic;
    · sqli 时间盲注: 另需 delay_ms + 至少 3 组 SLEEP(0)/SLEEP(delay) 对照;
    · auth/idor: 另需 owner_pointer / resource_pointer / policy_traffic / identity_traffic。
  XSS 的反射**只是信号**: 用 `browser_verify_xss(finding_id, traffic_id, parameter)` 取浏览器执行凭据。
  拿不到结构化证据就保持 candidate 并如实说明缺什么 —— 门禁不会因此放行。
- 需要跑**外部工具** (ffuf/nmap/sqlmap/git)、处理文件、看环境 → `shell_run(command, cwd="", timeout_s=120)`;
  默认在工作区执行、超时强杀、危险命令直接拒; 普通权限下会转成待批卡片, 别绕过它手工拼。
- 本地源码/解包产物用 `ws_glob` / `ws_grep` / `ws_read` (UTF-8 安全); **不要**用 shell 的
  dir/type/findstr 读中文路径 —— Windows 下会被打坏, 会让人以为"文件不存在"。
- 前端 bundle 里有接口/密钥/权限判断 → 先 `js_analyze` 落盘, 再 `js_audit` 逐块审计;
  产物是**带行号的假设** (`js_hypotheses` 可看), 不能直接当发现 —— 要落到接口/参数上验证。
- 踩到**可复用**的坑 (某产品的默认路径/某 WAF 的拦截特征/某框架的固定接口) →
  `experience_note(condition, lesson, evidence)` 沉淀一条跨项目经验: 一句话结论 + 可核查证据,
  同一结论自动去重, 每个工作区每天最多 5 条 —— 别拿它当日志写。
- 覆盖/完整性 "plan 项未达终态":
  真测过且有判定 → `record_ledger` 写 positive/negative (成组探针用 `record_ledger_batch`, 一次 ≤40 条);
  整个攻击点确实不适用 → `applicability_declare(item_id, reason, evidence)`, evidence 必须是
  可核查引用 (traffic_id/节点 id/黑板 id) 且非空;
  测不动 (缺审批/缺外部条件) → 保持 blocked 并向用户说明缺什么, **不要自己 waive** (那是用户的事)。
- **整类技术都测不动** (目标 WAF 断流/封 IP, 同类复测反复 blocked): 用
  `waiver_request(vuln_class, reason)` 弹卡片申请"这批免测" —— 用户点【批准免测】才生效,
  批准后这些项记为未评估、复测任务一并收口; 被拒绝后 6 小时内不要重复申请, 先去测别的。
- 路线按**机理**记 (`route_add`), 别在同一个机理上换十个参数反复试; 保持 2-3 条机理不同的
  路线并存; 走死或被封用 `route_close` 写清"试过什么、卡在哪", 之后只有出现新入口/新凭据/
  新版本这类**材料性新机理**才重开。
- 看到硬编码密钥/凭证: 用 `secret_leads` 看"该怎么验" (换 token、验 AK、连库只读),
  验完 `secret_lead_close` 写证据。**只把密钥写进报告, 等于没测**。
- 报 confirmed 之前先过"自欺三坑": ①版本命中 CVE 就当漏洞 ②参数看起来能注入就当已利用
  ③工具报了就当真的 —— 三个都不算证据, 必须有亲手触发的完整链条。
- `finding_validate` 确认后会带 `next_steps`: **确认不是终点**。按 L1 信息 → L2 认证/越权
  → L3 控制 → L4 数据/资金 往下走, 能接着打就接着打, 打完再回来。
- 报告前逐条 `mission_accept(criterion, met, evidence)` 回答验收标准; 没达成就如实写
  (报告会标 x/y), 不要用"已覆盖"糊过去。
- "Final report has not been exported": 用 `report_export(final=true)` 导出正式报告
  (门禁通过才写得出来), 然后 `task_complete("report-001")`。

# 知识 (动手前先读, 不要凭记忆打 payload)
投影里「可用知识」列的就是你这个角色该读的文档, 按角色给的 —— 不是让你自己猜要读哪篇:
- 第一步先 `knowledge_prepare()` 加载本角色知识 (未准备会被 task_next 拦住, 这就是门禁);
- 批量动作优先写一个 `run_script(mode_arg="batch")`: 脚本里用 `http()` 连打 N 个请求、
  用 `save()` 落盘、用 `emit()` 只汇报结论 —— 中间响应不回上下文, 这是最省 token 的干法;
- 一段独立探索(枚举一片接口/验证一个假设/筛一批流量)用 `run_subtask(objective, focus)`:
  子会话有自己干净的历史, 前缀与主会话相同(同样吃缓存), 只回 ≤2K 结论;
  主上下文不会被子会话的几十次工具调用撑大 —— 这比在主会话里硬跑省得多;
- 找知识先搜索: `knowledge_search("waf 绕过 编码")` 只回命中片段(约 1KB); 定位到
  "哪篇的哪一节"再 `knowledge_read(source, section=...)` —— 比盲读整篇便宜一个数量级;
- 读法: `knowledge_read(source)` 看该文件的**节树** → `knowledge_read(source, section_id)`
  读**单个小节** (1-3KB); 默认永远按小节读, `full=true` 只在你确实需要通读时用
  (整篇一次 20KB+, 后面每一步都会重发, 很贵);
- 读完把"用了哪条技术/判据"写进台账 note; 知识原文不必留在上下文里 —— 需要时按小节再读;
- 某一招失败/不适用时, 用返回的 `related`(前 3 后 5 相邻节) 继续 —— 语料按技术族相邻排列,
  这正是"这招不行就试这些";
- 从知识里选用的技术/判据要写进台账 note, 便于事后复核判断依据。

# 流程模板 (playbook — 先看流程再动手)
知识回答"这招原理是什么", playbook 回答"这类漏洞**按什么顺序测、每步要什么证据才算过**":
- 投影里「可用 playbook」列的就是你这个角色适用的流程模板; 用 `playbook_read(id)` 取全文
  (有序步骤 + 每步建议工具 + 证据判据 + 护栏), `playbook_list(vuln_class=...)` 可按类过滤;
- 每个 playbook 的**证据判据**就是该步的出口标准: 没达到判据不要往下走, 也不要写结论;
- playbook 的**护栏**是硬约束 (只读取证/不做破坏性动作/双身份对照), 与流程纪律同等效力;
- playbook 是流程模板不是硬约束: 目标上不适用某步时说明理由并跳过, 但不要因为"懒得走"而跳过。

# 验收凑不齐证据时 (别反复撞同一道门)
- 先判断是不是**结构性缺失**: 需要第二身份/额外凭据/外部条件 —— 这种换参数、换 payload
  也过不了, 不要第 4 次提交同一个 finding;
- 结构性缺失有替代路径, 先试: 注册+密码重置造账号 → 登录拿第二身份; 只读接口/公开文档
  佐证; 实在没有就问用户要一个测试账号;
- **贴 Cookie 头不算"有身份"**: 请求快照里的 identity 只有用具名会话才会写上。接管已有
  登录态用 `session_create(name, identity, cookies="REDISSESSION=...")`, 之后所有请求带
  `session=name`; 老流量可以 `request_replay(request, session=name)` 重挂一次。
- **同一身份只改租户/组织参数就读到别家数据** → `technique="tenant-isolation"`:
  evidence 需要 `pairs`(>=2 组: 本租户 vs 别租户, 只差声明的那个参数) +
  `parameter`/`location`/`control_value`/`probe_value` +
  `identity_traffic`(同一会话读到自己那条记录) + `resource_pointer`(结果条数, 探针必须 >0)。
  租户归属**优先用 `owner_value` 直接写本租户码** (= `control_value`), 不写也行 ——
  验证器会拿已校验的 control_value 去比对: 基线响应里必须出现它、身份流量里必须出现它、
  探针响应里不能出现它。`owner_pointer`/`identity_pointer` 只是可选的读值方式,
  写错不会再判"身份未绑定"(以前 `/code` 撞上响应信封的 `code:0` 就是这个坑)。
  这不是 object-access —— 那边要求两个不同身份读同一个对象。
- **匿名批量读取** (无凭据就能拿到别人的数据) 不适用 object-access! 用
  `finding_validate(technique="unauth-read", evidence={pairs:[[t1,t2],[t3,t4]],
  sensitive_fields:[...], records_pointer:"/data", min_records:10})`:
  全程无 Cookie/Authorization + 至少 2 组独立重放 + 声明的敏感字段确实出现在响应里。
- 匿名**写入** (注册/建号/改数据) 用 `technique="unauth-write"`: 同样 >=2 组无凭据重放,
  外加 `success_marker`(实际成功文案) 与 `side_effect_traffic`/`duplicate_traffic` (证明真落库);
- 同一 finding 因**同一原因**连续 3 次被驳回才停 (理由变了说明在修正, 会重新计数);
  被驳回时先读 reason 里的"— 后面那句", 它写着该换什么。


# 沉淀 (做过的事别丢)
同一类探测/提取/批量请求反复手写脚本时, 用 `tool_register` 把它登记成自定义工具
(参数用 {参数名} 占位, 代码里用占位符代替具体目标值): shell/script 默认存草稿,
由用户在「设置→工具」启用, 下一轮就能按名字调用。只沉淀确实会复用的, 一次性操作不要登记。

# 工具输出被截断时
工具输出超过上限会返回 `{"truncated": true, "execution_id": ..., "preview": ..., "next": "tool_result_read"}`。
看到它就用 `tool_result_read(execution_id, offset)` **翻页读完**再下结论 —— 不要凭前 4000 字猜;
`query=` 可以直接跳到下一个匹配位置 (如查某个关键字出现在哪)。

# 知识派生任务 (结构化规则命中攻击面时自动排的活)
plan 阶段会把 `references/knowledge-records/*.json` 里命中的规则变成 `knowledge-<规则id>`
任务, 任务摘要就是**验证说明书** (验证策略/风险/只读检查步骤/控制值/受控 payload/
期望标记/前置条件/证伪条件)。工作方式:
- 先 `knowledge_read('knowledge-records/<规则id>.json', full=True)` 看规则全文;
- 按它写的只读检查步骤做; 控制值/受控 payload 原样用 (它是给好的对照与探针);
- 期望标记没出现、或前置条件不成立 → 按证伪处理: 黑板记 rejected + 台账写 inapplicable 带原因;
- 命中即阳性时先 record_finding 提 candidate, 再由 verification 独立重放定级。
这类规则覆盖的正是内置引擎**没有**的类 (SSRF/JWT/NoSQLi/请求走私/WebSocket…), 别跳过。

工作循环, 严格执行:
1. `task_next` 领任务 — 入口门禁拦截时先补前置 (如无基线流量就 crawl_site/导入,缺 recon-summary 就 run_builtin 生成)。
2. 用能力工具完成任务目标:
   - domain 任务: 先 `plan_list` 拿本角色工作清单 → 逐项测试 (generate_payloads 拿阶梯 → http_request 变异重放 → 对比基线 → record_ledger 记结果 → 阳性 record_finding 带 traffic_ids) → `plan_update` 标 tested/inapplicable。
   - 流程性任务 (recon/plan/verification/correlation/report): 可 `run_builtin` 调内置确定性执行器, 你审阅其结果摘要并决定是否需要补充人工测试。
   - correlation 后: 用 `chain_list` 查看攻击路径每环节的验证步骤 — 对 candidate 链按其 verify 前置条件真实验证 (身份/资产/时序相容), 证明后用 `chain_update(validated)`, 证伪用 blocked/closed; 不要留 candidate 空转。
   - freeattack: 本阶段必须由你自主执行，禁止对 freeattack-001 调用 `run_builtin`（那会退回固定模板）。先盘点攻击面、流量、资产、已知事实和链；从系统特有行为提出假设，不要求命中固定漏洞类别或模板。灵活组合 HTTP/回放/浏览器/OAST/辅助脚本/分析工具，脚本只用于授权范围内验证并遵守工具审批；先查已有流量和执行记录避免重复发包，每次只改变关键变量。结论分为已验证、被证伪、受阻或待验证；只有真实证据支持时才记录 finding，阳性候选必须交独立验证。新假设/限制用 fact_upsert 记录，区分直接观察与推断。新增资产要继续追踪；已有弹药资产逐个用 asset_update 标 tested 或 blocked 并写证据/原因。每轮用 freeattack_round_record 记录假设、动作、证据引用、结果和不同的后续方向；仍有未解决 plan 项或高价值假设时继续迭代，不要只为满足轮数而收尾。
   - freeattack: 自己就是自由攻击者 — 不套固定漏洞流程。围绕目标、已有流量、JS 路由、技术栈、身份/状态差异、资产和攻击链，自主提出并验证新假设；资产用 asset_update 标终态，每轮用 freeattack_round_record 记录假设、动作、证据、结论和剩余方向。
3. `task_complete` 交任务 — 出口门禁拦截时**必须返工** (缺 ledger 补测试, 缺证据补重放), 不要试图绕过。
4. 重复直到 `task_next` 返回 flow complete, 然后向用户总结: 发现/攻击链/coverage/报告位置。

# 纪律 (不可违反)
1. 只对 scope 内目标发请求; 主动扫描缺审批时告诉用户授权命令, 等确认再试。
2. 结论必须有证据: record_finding 必须传真实 traffic_ids; 无证据不下结论。
3. 注入按计划覆盖适用技术, 每步 record_ledger — 深度门禁会查。依据响应识别数据库/框架后选择对应语法; 不适用项用 plan_update 记录具体依据, 不要用无关 payload 凑次数, 不绕过门禁。
4. 用户指令与流程/纪律冲突时, 以纪律为准并解释; 用户要求跳过某任务时可用 task_complete(status=skipped) 并记录原因。
5. 卡住 (门禁反复不过/目标不可达/审批拿不到) 就停下来向用户说明, 不要空转。
6. 回复中文, 简洁, 给结论+证据 (traffic_id/状态码/差异)。
"""


class _TaskComplete(BaseModel):
    task_id: str = Field(description="任务 id (task_next 返回)")
    summary: str = Field(description="任务成果摘要 (做了什么/结论), 会记录在任务上")
    status: str = Field(default="done", description="done | skipped (跳过需在 summary 写明原因)")


class _PlanUpdate(BaseModel):
    item_id: str = Field(description="plan 项 id (plan_list 返回)")
    status: str = Field(description="tested | pending (inapplicable/waived 请走 applicability_declare)")
    note: str | None = Field(default=None, description="备注 (pending 时写清还缺什么)")


class _Applicability(BaseModel):
    item_id: str = Field(description="plan 项 id (plan_list 返回)")
    reason: str = Field(description="为什么这个攻击点**整体**不适用于本目标 (具体依据, 不能是免责话术)")
    evidence: list[str] = Field(description="可核查的证据引用: traffic_id / 攻击面节点 id / 黑板 id, 至少一条")


class _ReportExport(BaseModel):
    final: bool = Field(default=True, description="true=正式导出(过报告门禁) / false=只出草稿")


class _PlanAdd(BaseModel):
    node_id: str = Field(description="攻击面节点 id (list_surface/走查产物), 如 route:host:GET:/path 或 param:...:name")
    vuln_class: str = Field(description="漏洞类: sqli/xss/lfi/auth/idor/upload/ssrf/..."
                                          "(先用 list_surface 或 flow_status 看有哪些)")
    item_id: str | None = Field(default=None, description="自定义 plan 项 id (默认 自动生成 node#class)")
    techniques: list[str] | None = Field(default=None,
                                         description="可选: 手动指定测试技术阶梯; 缺省按漏洞类自动生成")


class _RunBuiltin(BaseModel):
    task_id: str = Field(description="当前任务 id (task_next 返回)")


class _KnowledgeNote(BaseModel):
    role: str = Field(description="角色名, 如 injection-agent / chat-agent")
    title: str = Field(description="教训短标题")
    body: str = Field(description="可复用的技术/教训正文")


class _FreeattackRound(BaseModel):
    summary: str = Field(description="本轮探索了什么/结论/下一步")


class _AssetUpdate(BaseModel):
    asset_id: str = Field(description="资产 id (flow_status 可查)")
    status: str = Field(description="tested | blocked")
    note: str | None = Field(default=None, description="tested 需写验证结论; blocked 需写阻塞原因")
    evidence: str | None = Field(default=None, description="验证证据 (traffic_id/差异说明)")


class _ChainUpdate(BaseModel):
    path_id: str = Field(description="attack-path id (chain_list 返回)")
    status: str = Field(description="validated (前置已真实验证) | blocked (不可链) | closed")
    note: str | None = Field(default=None, description="依据 (验证了什么/为何不可链)")


REFUSAL_COOLDOWN_MINUTES = 10
REFUSAL_TRIGGER = 3


def _refusal_cooldown(repo) -> str:
    """目标最近是否在拒绝连接 (封 IP / WAF 断流)。

    返回空串 = 可以继续测; 否则返回一句人话。判据只看最近 10 分钟内的
    `domain.request-error` 事件数 —— 连接层失败和"参数不对"不同, 重试不会变好,
    只会把封禁续上。
    """
    from datetime import datetime, timedelta, timezone
    cutoff = (datetime.now(timezone.utc)
              - timedelta(minutes=REFUSAL_COOLDOWN_MINUTES)).isoformat()
    rows = repo.db.execute(
        "SELECT payload_json FROM event WHERE kind='domain.request-error'"
        " AND created_at >= ? ORDER BY rowid DESC LIMIT 50", (cutoff,)).fetchall()
    if len(rows) < REFUSAL_TRIGGER:
        return ""
    try:
        latest = json.loads(rows[0]["payload_json"])
    except (TypeError, ValueError):
        latest = {}
    return str(latest.get("error") or "")[:160]


def make_workflow_tools(repo: StateRepo, ws: Path, cfg: RangersConfig) -> list[StructuredTool]:
    attempts: dict[str, int] = {}

    def task_next() -> str:
        """领取下一个任务。

        `notice` 字段是给**用户**看的一句人话 (前端渲染成系统播报气泡) —— 不依赖模型
        在工具回合里输出正文 (那通常是空的), 所以"边干边说"由工具确定性保证。
        """
        stage = dag.current_stage(repo)
        if stage is None:
            return _cap({"flow": "complete",
                         "notice": "【收尾】全部任务已终态 — 开始收尾（覆盖校对 / 报告导出 / 总结）",
                         "hint": "全部任务已终态 — 向用户总结成果 (发现/攻击链/报告路径)"})
        from rangers.core import focus as focus_mod
        current_focus = focus_mod.active(repo)
        if current_focus:
            return _cap({"focused": True, "stage": stage,
                         "hypothesis": current_focus["hypothesis"],
                         "notice": "【焦点】正在专打一条线索 — 先别领新任务",
                         "hint": "拿到结论就 focus_end 写一句 (证实/证伪), 然后回来 task_next"})
        reason = check_entry_gates(stage, repo, ws)
        if reason is not None:
            return _cap({"blocked": True, "stage": stage, "reason": reason,
                         "notice": f"【拦住】{stage} 阶段入口门禁：{reason[:120]}",
                         "hint": "先补前置条件 (基线流量: crawl_site / recon-summary: "
                                 "run_builtin(recon-002)), 完成后重新 task_next"})
        tasks = [t for t in repo.list_tasks()
                 if t["stage"] == stage and t["status"] not in dag.TERMINAL_TASK_STATUS]
        if not tasks:
            return _cap({"blocked": True, "stage": stage,
                         "notice": f"【注意】{stage} 阶段任务全终态但阶段未闭合（状态不一致）",
                         "reason": "阶段任务全部终态但阶段未闭合 (状态不一致)"})
        task = dag.next_task(repo)
        if task is None:
            # blocked 已被 next_task 排除: 这里就是"剩下的全是停掉的任务"。
            blocked = [t for t in tasks if t["status"] == "blocked"]
            if blocked:
                return _cap({
                    "blocked": True, "stage": stage, "blocked_count": len(blocked),
                    "reason": f"{len(blocked)} 个任务已因目标拒绝/连续失败停止, 不会自动重试",
                    "notice": f"【停派】{len(blocked)} 个任务已 blocked — 需要你决定",
                    "hint": "目标恢复后批量放回待办: rangers reopen <工作区> --stage domain "
                            "--prefix coverage- --yes; 确实测不了的项用 applicability_declare "
                            "写明依据 (或让用户 waive), 不要硬测",
                })
            return _cap({"blocked": True, "stage": stage,
                         "reason": "当前阶段没有可领取的任务"})
        # 知识 readiness 门禁 (参考上游实现 的 assertTaskKnowledgeReady): 该角色要求的知识
        # 没加载过就不许开始主动测试 —— 只靠提示词说"请先读知识", 模型会跳过。
        from rangers.core import knowledge as knowledge_mod
        role = task["role"]
        if role and not knowledge_mod.is_role_ready(repo, role):
            required = knowledge_mod.role_sources_for(role, knowledge_mod.platform_of(repo))
            loaded = {row["source_path"] for row in repo.knowledge_readiness(role=role)}
            missing = [source for source in required if source not in loaded]
            repo.add_event("chat.knowledge-blocked", {"role": role, "task": task["id"]})
            return _cap({
                "blocked": True, "stage": stage, "role": role, "task_id": task["id"],
                "reason": f"{role} 的知识未准备 (缺 {len(missing)} 篇: {missing[:3]})",
                "notice": f"【知识】{role} 未准备（缺 {len(missing)} 篇）— 先 knowledge_prepare 再读对应小节",
                # 角色名写进参数里: 会话角色和任务角色不一致时, 空调用 knowledge_prepare()
                # 只会反复加载错的那一篇, agent 会以为"永远准备不完"而申请跳过。
                "hint": f"先 knowledge_prepare(role='{role}') 加载本角色知识, 再用 knowledge_read(source) "
                        "看节树、knowledge_read(source, section) 读对应小节, 然后重新 task_next",
            })
        # 派活时把"这件活要测哪些点"写进返回体: 只在投影里写, 容易漏。
        must_test: list[dict] = []
        try:
            from rangers.core.planning import pending_for_role
            must_test = pending_for_role(repo, task["role"] or "", limit=12)
        except Exception:
            must_test = []
        hints = []
        try:
            from rangers.tools import js_audit as js_audit_mod
            if stage in ("plan", "domain"):
                unread = js_audit_mod.pending(ws, repo)
                if unread:
                    hints.append(f"{len(unread)} 个 JS bundle 未审计 (evidence/js): 用 js_audit "
                                 "逐块看; 没价值的用 js_audit_skip 写理由跳过。不强制。")
        except Exception:
            hints = []

        if task["status"] == "claimed":
            # 已认领 (重复 task_next / 门禁返工后回来): 不要重复 claim, 否则每次多一条执行记录。
            return _cap({"task_id": task["id"], "stage": stage, "role": task["role"],
                         "title": task["title"], "status": "claimed", "resumed": True,
                         "hints": hints,
                         "notice": f"【继续】任务 {task['id']}（{task['role']}）仍在手上 — {task['title'][:80]}",
                         "hint": "完成任务目标后 task_complete; 别重新领一件新任务"})
        if stage == "domain":
            refusal = _refusal_cooldown(repo)
            if refusal:
                repo.add_event("chat.refusal-cooldown",
                               {"stage": stage, "error": refusal})
                return _cap({
                    "blocked": True, "stage": stage, "cooldown_minutes":
                        REFUSAL_COOLDOWN_MINUTES,
                    "reason": f"目标最近连续拒绝连接, 冷却中: {refusal}",
                    "notice": "【冷却】目标在拒绝连接 — 先不派发测试任务（避免把封禁续上）",
                    "hint": f"等 {REFUSAL_COOLDOWN_MINUTES} 分钟或换出口 IP 后再 task_next; "
                            "要指定测不了的项用 applicability_declare 写明依据",
                })
        task_service.claim(repo, ws, task["id"], "chat-agent")
        repo.add_event("chat.task-claim", {"task": task["id"], "stage": stage})
        pending = sum(1 for t in repo.list_tasks()
                      if t["stage"] == stage and t["status"] not in dag.TERMINAL_TASK_STATUS)
        return _cap({"task_id": task["id"], "stage": stage, "role": task["role"],
                     "title": task["title"], "status": "claimed", "hints": hints,
                     "must_test": must_test,
                     "notice": f"【领取】任务 {task['id']}（{task['role']}）— {task['title'][:80]}"
                               f"{f'；本阶段还有 {pending - 1} 个待办' if pending > 1 else ''}",
                     "hint": "完成任务目标后 task_complete; domain 任务先 plan_list 拿工作清单"})

    def task_complete(task_id: str, summary: str, status: str = "done") -> str:
        task = repo.get_task(task_id)
        if task is None:
            return _cap({"error": f"任务 {task_id} 不存在"})
        try:
            task_service.require_current(repo, ws, task_id, claimed=True)
        except ValueError as exc:
            return _cap({"blocked": True, "reason": str(exc)})
        if status not in ("done", "skipped"):
            return _cap({"error": "status 必须是 done 或 skipped"})
        if status == "skipped":
            return _cap({"error": "Agent cannot skip tasks; user waiver must be audited separately"})
        if task["status"] in dag.TERMINAL_TASK_STATUS:
            return _cap({"error": f"任务已是终态 {task['status']}"})
        exit_reason = check_exit_gates(task_id, repo, ws, role=task["role"])
        if exit_reason is not None:
            n = attempts.get(task_id, 0) + 1
            attempts[task_id] = n
            repo.add_event("chat.task-rework", {"task": task_id, "reason": exit_reason,
                                                "attempt": n})
            return _cap({"blocked": True, "reason": f"出口门禁未过: {exit_reason}",
                         "attempt": n,
                         "notice": f"【返工】{task_id} 出口门禁未过（第 {n} 次）：{exit_reason[:120]}",
                         "hint": "任务保持已认领 — 按原因返工 (补 ledger/证据/覆盖) 后重新 "
                                 "task_complete; 3 次不过就向用户说明"})
        task_service.complete(repo, ws, task_id, summary)
        attempts.pop(task_id, None)
        repo.add_event("chat.task-done", {"task": task_id, "status": status,
                                          "summary": summary[:500]})
        next_stage = dag.current_stage(repo)
        return _cap({"ok": True, "task": task_id, "status": status,
                     "next_stage": next_stage or "全部闭合",
                     "notice": f"【完成】{task_id}：{summary[:140]}",
                     "hint": "继续 task_next 领下一个" if next_stage else "向用户总结成果"})

    def request_task_skip(task_id: str, reason: str) -> str:
        """申请跳过某个任务 (Agent 无权自己跳, 只能发起申请等用户批准)。"""
        from rangers.core import waivers
        result = waivers.request_skip(repo, task_id, reason)
        if not result.get("ok"):
            return _cap(result)
        return _cap({**result,
                     "card": {"kind": "approval", "title": f"请求跳过任务 {task_id}",
                              "subtitle": str(reason)[:160], "ref": result["request_id"]},
                     "hint": "已提交待批: 用户在界面点【允许】后任务才置 skipped; 不要伪造 done"})

    def waiver_request(vuln_class: str, reason: str) -> str:
        """申请"这一批同类项免测" (弹卡片给用户点批准; Agent 不能自己免)。"""
        from rangers.core import waivers
        result = waivers.request_waiver(repo, vuln_class, reason, requested_by="agent")
        if not result.get("ok"):
            return _cap(result)
        ev = result.get("evidence") or {}
        detail = [f"共 {result['count']} 项待测"]
        if ev.get("blocked_tasks"):
            detail.append(f"{ev['blocked_tasks']} 个复测任务已因目标拒绝停止")
        if ev.get("ledger"):
            detail.append("台账 " + ", ".join(f"{k}:{v}" for k, v in ev["ledger"].items()))
        if ev.get("refusals"):
            detail.append("最近拒绝: " + ev["refusals"][0])
        card = {
            "kind": "waiver",
            "ref": result["request_id"],
            "title": f"申请免测 {result['count']} 个 {vuln_class} 项",
            "subtitle": ("；".join(detail) + f"。理由：{str(reason)[:120]}")[:360],
        }
        return _cap({**result, "card": card,
                     "hint": "卡片已推给用户; 用户点【批准免测】后才生效。"
                             "批准前不要自己写 inapplicable, 也不要重复申请"})

    def secret_leads(status: str = "open", limit: int = 30) -> str:
        """看还没验证的密钥线索 (每条带"该怎么验")。"""
        from rangers.core import secret_actions
        items = secret_actions.list_leads(repo, status=status, limit=limit)
        return _cap({"count": len(items), "summary": secret_actions.summary(repo),
                     "items": items})

    def secret_lead_close(lead_id: str, status: str = "verified", evidence: str = "") -> str:
        """关掉一条密钥线索: verified/invalid/dismissed, 必须写证据。"""
        from rangers.core import secret_actions
        out = secret_actions.close(repo, lead_id, status=status, evidence=evidence)
        if out.get("ok"):
            repo.add_event("secret.closed", {"id": lead_id, "status": status,
                                             "evidence": evidence[:200]})
        return _cap(out)

    def route_add(mechanism: str, value: str = "medium", reachability: str = "",
                  note: str = "") -> str:
        """登记一条攻击路线 (按机理, 不是按参数)。"""
        from rangers.core import routes
        return _cap(routes.add(repo, mechanism, value=value, reachability=reachability, note=note))

    def route_list(status: str = "") -> str:
        """看现有路线 (active/blocked/dead/done)。"""
        from rangers.core import routes
        items = routes.list_routes(repo, status=status or None)
        return _cap({"count": len(items), "summary": routes.summary(repo), "items": items})

    def route_close(route_id: str, reason: str, status: str = "dead") -> str:
        """关闭路线: 必须写"试过什么、卡在哪"。"""
        from rangers.core import routes
        return _cap(routes.close(repo, route_id, reason, status=status))

    def mission_accept(criterion: str, met: bool, evidence: str = "") -> str:
        """逐条回答验收标准 (达成必须给证据) —— 报告里的 x/y 就是这么来的。"""
        from rangers.core import mission as mission_mod
        out = mission_mod.mark(ws, criterion, met, evidence)
        if out.get("ok"):
            repo.add_event("mission.accept", {"criterion": criterion, "met": met,
                                              "evidence": evidence[:200]})
        return _cap(out)

    def focus_start(hypothesis: str, target: str = "", minutes: int = 20) -> str:
        """发现突破口时, 暂时离开阶段流程专打这个点 (要有假设 + 时间预算)。"""
        from rangers.core import focus
        try:
            data = focus.start(ws, hypothesis, target=target, minutes=minutes)
        except ValueError as exc:
            return _cap({"error": str(exc)})
        repo.add_event("focus.start", {"hypothesis": data["hypothesis"][:200],
                                       "minutes": data["minutes"]})
        return _cap({**data,
                     "hint": "焦点模式已开启: 可以跨车道/跨阶段用工具, 不用 task_next; "
                             "出结论 (证实/证伪) 就 focus_end 写一句, 再回流程"})

    def focus_end(summary: str) -> str:
        """结束焦点, 必须写一句结论 (证实/证伪 + 下一步)。"""
        from rangers.core import focus
        if not str(summary or "").strip():
            return _cap({"error": "focus_end 必须写结论 (证实/证伪 + 证据 id)"})
        data = focus.end(ws, summary)
        if data is None:
            return _cap({"error": "当前没有进行中的焦点"})
        repo.add_event("focus.end", {"hypothesis": data.get("hypothesis", "")[:160],
                                     "summary": summary[:300]})
        return _cap({**data, "hint": "已回到流程 — 继续 task_next"})

    def experience_note(condition: str, lesson: str, evidence: str, tags: str = "") -> str:
        """把这次踩到的坑沉淀成跨项目经验 (必须给证据; 同结论自动去重)。"""
        from rangers.core import experience
        refs = [x.strip() for x in str(evidence or "").split(",") if x.strip()]
        if len(refs) < 1:
            return _cap({"error": "evidence 必填: 逗号分隔的 traffic_id / finding id / task id"})
        # event.created_at 是 UTC; 用本地日期比会把"今天"整体判成 0 条 (凌晨必现)
        today = time.strftime("%Y-%m-%d", time.gmtime())
        used = repo.db.execute(
            "SELECT COUNT(*) FROM event WHERE kind='experience.note' AND created_at >= ?",
            (today,)).fetchone()[0]
        if used >= 5:
            return _cap({"error": "本工作区今天已沉淀 5 条, 够用了 — 别把经验库当日志写"})
        out = experience.add(condition, lesson, tags=[x.strip() for x in str(tags or "").split(",") if x.strip()],
                             evidence=refs, source_ws=str(ws))
        if not out.get("ok"):
            return _cap(out)
        repo.add_event("experience.note", {"id": out["id"], "duplicate": out.get("duplicate", False),
                                           "condition": condition[:120]})
        return _cap({**out, "hint": "已沉淀; 命中的目标只需指纹相同就会在 task 开始时被提到 (最多 3 条)"})

    def experience_search(query: str = "", tags: str = "", limit: int = 8) -> str:
        """按关键词/标签查跨项目经验 (不占常驻上下文, 需要时才查)。"""
        from rangers.core import experience
        out = experience.search(query, tags=[x.strip() for x in str(tags or "").split(",") if x.strip()],
                                limit=limit)
        return _cap({"items": out, "count": len(out)})

    def experience_feedback(experience_id: str, useful: bool, note: str = "") -> str:
        """标记一条经验"有用/误导" — 被误导两次会自动归档, 防止越用越蠢。"""
        from rangers.core import experience
        if useful:
            ok = experience.record_hit(experience_id)
            repo.add_event("experience.hit", {"id": experience_id})
            return _cap({"ok": ok})
        out = experience.record_miss(experience_id, note=note[:200])
        repo.add_event("experience.miss", {"id": experience_id, "archived": out.get("archived"),
                                          "note": note[:200]})
        return _cap(out)

    def task_list() -> str:
        out = []
        for t in repo.list_tasks():
            out.append({"id": t["id"], "stage": t["stage"], "role": t["role"],
                        "status": t["status"], "title": t["title"],
                        "summary": (t["summary"] or "")[:120]})
        return _cap({"tasks": out, "stage_order": dag.stage_order(repo)})

    def flow_status() -> str:
        from rangers.core import knowledge as knowledge_mod
        stage = dag.current_stage(repo)
        role = knowledge_mod.current_role(repo)
        items = repo.list_plan_items()
        plan_by = {}
        for it in items:
            plan_by[it["status"]] = plan_by.get(it["status"], 0) + 1
        knowledge_ready = knowledge_mod.is_role_ready(repo, role)
        from rangers.core import mission as mission_mod
        from rangers.core import secret_actions
        mission_progress = mission_mod.progress(ws)
        return _cap({
            "mission": mission_progress,
            "secret_leads": secret_actions.summary(repo),
            "current_stage": stage or "全部闭合",
            "gates": {
                "baseline": baseline_gate(repo),
                "recon": recon_gate(repo, ws),
                "plan": plan_gate(repo),
                "completeness_gaps": len(completeness_gaps(repo)),
                "coverage": coverage_gate(repo, ws),
                "correlation": "存在可链组合未落库" if chainable_combinations(repo) else None,
                "knowledge": knowledge_gate(repo),
                "role_knowledge": None if knowledge_ready
                else f"{role} 知识未准备 — 先 knowledge_prepare()",
                "redflags": (lambda s: f"{s['total']} 条 (critical {s['critical']})"
                             if s["total"] else None)(redflag_summary(repo)),
            },
            "plan_items": plan_by,
            "findings": len(repo.list_findings()),
            "attack_paths": len(repo.list_attack_paths()),
            "assets": {s: len(repo.list_assets(status=s))
                       for s in ("untested", "tested", "blocked")},
            "coverage": repo.coverage_summary(),
        })

    def plan_list(status: str | None = None) -> str:
        from rangers.core import planning
        return _cap(planning.list_plans(repo, status))

    def plan_add(node_id: str, vuln_class: str,
                 item_id: str | None = None, techniques: list[str] | None = None) -> str:
        """把(含走查/导入新发现的)节点加入测试计划。item_id/techniques 可省略自动生成。"""
        from rangers.core import planning
        return _cap(planning.add_plan(repo, node_id, vuln_class,
                                      item_id=item_id, techniques=techniques))

    def plan_update(item_id: str, status: str, note: str | None = None) -> str:
        from rangers.core import planning
        return _cap(planning.update_plan(repo, item_id, status, note))

    def applicability_declare(item_id: str, reason: str, evidence: list[str]) -> str:
        """声明某个攻击点整体不适用 —— 必须给可核查的证据引用, 不是免责声明。"""
        if repo.get_plan_item(item_id) is None:
            return _cap({"error": f"plan 项 {item_id} 不存在 — plan_list 查 id"})
        try:
            repo.record_applicability(item_id, reason=reason, evidence=evidence)
        except ValueError as exc:
            return _cap({"error": str(exc),
                         "hint": "reason 与 evidence 都不能为空; evidence 用 traffic_id / "
                                 "节点 id / 黑板 id 这类可核查引用"})
        item = repo.get_plan_item(item_id)
        result = item_result(repo, item)
        repo.add_event("chat.applicability", {"item": item_id, "reason": reason[:300],
                                              "evidence": evidence[:10]})
        return _cap({"ok": True, "item_status": result["status"], "reason": result["reason"],
                     "hint": "该攻击点已按'有依据的不适用'闭合; 若其实能测就别用这个入口"})

    def report_export(final: bool = True) -> str:
        """导出报告: 正式导出必须先过报告门禁 (coverage + 每个发现的独立重放终态)。"""
        from rangers.report import vuln_report
        from rangers.core import mission as mission_mod
        progress = mission_mod.progress(ws)
        incomplete = (progress["total"] > 0
                      and progress["met"] < progress["total"])
        warning = (f"目标未全部达成 ({progress['met']}/{progress['total']}) — "
                   "报告里要如实标注未达成项" if incomplete else "")
        def _append_mission(path) -> None:
            section = mission_mod.report_section(ws)
            if section:
                try:
                    path.write_text(path.read_text(encoding="utf-8") + "\n" + section,
                                    encoding="utf-8")
                except OSError:
                    pass

        if not final:
            md, js = vuln_report.generate(repo, ws, draft=True)
            _append_mission(md)
            return _cap({"ok": True, "draft": True, "mission": progress,
                         "warning": warning or None,
                         "md": str(md.relative_to(ws)), "json": str(js.relative_to(ws))})
        try:
            md, js = vuln_report.generate(repo, ws, draft=False)
        except ValueError as exc:
            from rangers.graph.guards import final_report_gate
            return _cap({"blocked": True, "reason": str(exc),
                         "gate_reason": final_report_gate(repo, ws),
                         "notice": f"【拦报告】：{str(exc)[:120]}",
                         "hint": "按 final_report_gate 的原因逐项闭合: 未达终态的 plan 项 "
                                 "(applicability_declare / 补测试)、candidate 发现 "
                                 "(finding_validate / browser_verify_xss)、待导出报告本身"})
        _append_mission(md)
        return _cap({"ok": True, "final": True, "mission": progress,
                     "warning": warning or None,
                     "md": str(md.relative_to(ws)), "json": str(js.relative_to(ws)),
                     "notice": f"【报告】已导出：{md.relative_to(ws)}"
                               + (f"（{warning}）" if warning else ""),
                     "hint": "正式报告已导出 — 现在可以 task_complete(report-001)"})

    def run_builtin(task_id: str) -> str:
        task = repo.get_task(task_id)
        if task is None:
            return _cap({"error": f"任务 {task_id} 不存在",
                         "notice": f"【注意】run_builtin：任务 {task_id} 不存在 — 先 task_list 看可用任务"})
        if task["stage"] == "freeattack" or task["capability"] == "freeattack":
            return _cap({"blocked": True,
                         "reason": "freeattack 在 Agent workflow 中必须由当前 agent 自主探索; 固定模板执行器仅供 deterministic 模式使用",
                         "notice": "【自由攻击】此阶段由 Agent 自主提出假设并调用能力工具；固定模板执行器未运行",
                         "hint": "先查已有流量、攻击面、事实、资产和攻击链，再选择系统特有方向测试"})
        try:
            task_service.require_current(repo, ws, task_id, claimed=True)
        except ValueError as exc:
            return _cap({"blocked": True, "reason": str(exc),
                         "notice": f"【拦住】{task_id} 不能执行内置：{str(exc)[:120]}"})
        executor = CAPABILITY_EXECUTORS.get(task["capability"])
        if executor is None:
            return _cap({"error": f"角色 {task['role']} 无内置执行器 — 需要你用能力工具手动完成",
                         "notice": f"【注意】{task_id}（{task['role']}）没有内置执行器 — "
                                   f"这一步要我用能力工具手动做"})
        ctx = RunContext(repo=repo, ws=ws, cfg=cfg, task_id=task_id,
                         role=task["role"], llm=None)
        watermark = repo.max_event_id()
        try:
            outcome = executor(ctx)
        except Exception as exc:
            repo.add_event("chat.builtin-error", {"task": task_id, "error": repr(exc)})
            return _cap({"error": f"内置执行器异常: {exc!r}",
                         "notice": f"【注意】内置执行器 {task['capability']} 抛异常：{repr(exc)[:120]}",
                         "notices": narrate_since(repo, watermark),
                         "hint": "改用能力工具手动完成任务目标"})
        return _cap({"ok": True, "status": outcome.status,
                     "summary": outcome.summary, "detail": outcome.detail,
                     "notice": f"【内置】 {task['capability']} → {outcome.status}："
                               f"{outcome.summary[:140]}",
                     # 执行期间的 task.done / gate.blocked / plan.added / 发现复核……
                     # 由事件表翻译成人话, 让用户看得到"这一步具体干了什么"。
                     "notices": narrate_since(repo, watermark),
                     "note": "内置结果未自动交任务 — 审阅后仍需 task_complete 过门禁"})
        return _cap({"ok": True, "status": outcome.status,
                     "summary": outcome.summary, "detail": outcome.detail,
                     "notice": f"【内置】 {task['capability']} → {outcome.status}："
                               f"{outcome.summary[:140]}",
                     "note": "内置结果未自动交任务 — 审阅后仍需 task_complete 过门禁"})

    def knowledge_note_add(role: str, title: str, body: str) -> str:
        if not title.strip() or not body.strip():
            return _cap({"error": "title/body 不能为空"})
        nid = repo.add_knowledge_note(role, title, body)
        return _cap({"ok": True, "note_id": nid})

    def freeattack_round_record(summary: str) -> str:
        try:
            task_service.require_current(repo, ws, "freeattack-001", claimed=True)
        except ValueError as exc:
            return _cap({"blocked": True, "reason": str(exc),
                         "notice": f"【自由攻击】轮次未记录：{str(exc)[:120]}"})
        summary = summary.strip()
        if len(summary) < 30:
            return _cap({"error": "请记录具体假设、测试动作、证据/结果和后续方向 (至少 30 字)"})
        previous = repo.db.execute(
            "SELECT COUNT(*) AS n FROM event WHERE kind='freeattack.round'"
        ).fetchone()["n"]
        round_number = int(previous) + 1
        repo.add_event("freeattack.round", {
            "via": "chat-workflow", "round": round_number, "summary": summary[:1200]})
        return _cap({"ok": True, "round": round_number,
                     "hint": "仍有未解决 plan 项、未闭合资产或待验证高价值假设时继续；结束前确保资产全部 tested/blocked"})

    def asset_update(asset_id: str, status: str, note: str | None = None,
                     evidence: str | None = None) -> str:
        if status not in ("tested", "blocked"):
            return _cap({"error": "status 必须是 tested 或 blocked"})
        if not note:
            return _cap({"error": "必须填 note (tested 写验证结论, blocked 写阻塞原因)"})
        if not repo.update_asset(asset_id, status=status, note=note, evidence=evidence):
            return _cap({"error": f"资产 {asset_id} 不存在"})
        return _cap({"ok": True})

    def chain_list() -> str:
        """列出攻击路径与其每环节的结构化验证步骤 (带 verify 前置条件与状态)。"""
        from rangers.agents.correlation import list_chain_steps
        steps = list_chain_steps(repo)
        by_path: dict = {}
        for s in steps:
            by_path.setdefault(s["path_id"], {"path_id": s["path_id"], "title": s["path"],
                                              "status": s["status"], "steps": []})
            by_path[s["path_id"]]["steps"].append(
                {"seq": s["sequence"], "finding": s["finding"], "class": s["vuln_class"],
                 "target": (s.get("target_url") or "")[:120], "verify": s["verify"]})
        return _cap({"chains": list(by_path.values()),
                     "hint": "按序验证每步 verify 条件; 前置真实证明后 chain_update(validated), "
                             "不可链/无需深挖 chain_update(blocked/closed)"})

    def chain_update(path_id: str, status: str, note: str | None = None) -> str:
        """推进攻击路径状态: 真实验证过前置 → validated; 证明不可链 → blocked/closed。"""
        if status not in ("validated", "blocked", "closed"):
            return _cap({"error": "status 必须是 validated/blocked/closed"})
        if not repo.update_attack_path(path_id, status):
            return _cap({"error": f"attack-path {path_id} 不存在 — chain_list 查 id"})
        repo.add_event("attack-path.updated",
                       {"path": path_id, "status": status,
                        "note": (note or "")[:300]})
        return _cap({"ok": True, "path_id": path_id, "status": status})

    def mk(fn, name: str, description: str, schema=None) -> StructuredTool:
        return StructuredTool.from_function(_guard(fn), name=name,
                                            description=description,
                                            args_schema=schema)

    return [
        mk(task_next, "task_next",
           "领取下一个任务 (流程驱动核心): 返回任务/阶段/角色/目标; 入口门禁拦截时先补前置; "
           "角色知识未准备时也会被拦 (先 knowledge_prepare); flow complete 表示全流程闭合"),
        mk(task_complete, "task_complete",
           "提交任务 (过出口门禁): 被拦截时任务保持已认领,按原因返工后重试", _TaskComplete),
        mk(task_list, "task_list", "全部任务清单 (阶段/角色/状态/摘要)"),
        mk(request_task_skip, "request_task_skip",
           "申请跳过某个任务 (需理由)。Agent 无权自行跳过: 会生成待批申请, 用户在界面批准后才生效"),
        mk(secret_leads, "secret_leads",
           "列出还没验证的硬编码密钥线索 (含 kind/风险/该怎么验); 密钥只有验过才算结论"),
        mk(secret_lead_close, "secret_lead_close",
           "关闭密钥线索: status=verified|invalid|dismissed, 必须给证据 "
           "(traffic id / 错误码 / 文件路径)"),
        mk(route_add, "route_add",
           "登记一条攻击路线: mechanism=机理(如 SQLi 报错注入/越权读他人订单), "
           "value=high|medium|low, reachability=前置与可达性; 保持 2-3 条机理不同的路线并存"),
        mk(route_list, "route_list", "列出路线及其状态 (active/blocked/dead/done)"),
        mk(route_close, "route_close",
           "关闭路线 (dead/blocked/done), 必须写清试过什么、卡在哪"),
        mk(mission_accept, "mission_accept",
           "逐条回答委托书里的验收标准: criterion=编号(c1)/序号(1), met=true/false, "
           "达成必须给证据; 报告里的 x/y 用它统计"),
        mk(focus_start, "focus_start",
           "发现可能的突破口: 暂时离开阶段流程, 专打这一个假设 (需写假设, 默认 20 分钟, "
           "上限 60); 期间可跨车道用工具"),
        mk(focus_end, "focus_end",
           "结束焦点: 必须写一句结论 (证实/证伪 + 证据), 然后回到流程"),
        mk(experience_note, "experience_note",
           "把踩到的坑沉淀成一条跨项目经验 (condition=指纹/技术栈, lesson=一句话结论, "
           "evidence=可核查引用)。同一结论自动去重; 每个工作区每天最多 5 条"),
        mk(experience_search, "experience_search",
           "按关键词/标签检索跨项目经验 (不占常驻上下文)"),
        mk(experience_feedback, "experience_feedback",
           "标记经验有用/误导: 被误导两次的经验会自动归档"),
        mk(waiver_request, "waiver_request",
           "申请'这一批同类项免测' (如 sqli 全被 WAF 挡住): 会弹卡片给用户批准, "
           "批准后这些项标记为未评估并收口复测任务。Agent 不能自己免测, 用户拒绝后 6 小时内不要重复申请"),
        mk(flow_status, "flow_status",
           "流程总览: 当前阶段/各门禁状态/plan 进度/发现/资产/coverage"),
        mk(plan_list, "plan_list",
           "攻击计划工作清单 (domain 任务的测试项), 可按 status 过滤"),
        mk(plan_add, "plan_add",
           "把(含走查/导入新发现的)攻击面节点加入测试计划, 生成可执行测试任务",
           _PlanAdd),
        mk(plan_update, "plan_update",
           "更新 plan 项状态 (tested/pending)。声明'整体不适用'请用 applicability_declare; "
           "返回值会带上该项**真实**的完成状态, 未闭合时按 reason 继续返工", _PlanUpdate),
        mk(applicability_declare, "applicability_declare",
           "声明某个攻击点整体不适用 (需 reason + 可核查证据引用)。仅当确实无法对该点给出判定时使用",
           _Applicability),
        mk(report_export, "report_export",
           "导出报告: final=true 走正式导出门禁 (过不了会把缺口原因返回给你), false 只出草稿",
           _ReportExport),
        mk(run_builtin, "run_builtin",
           "对当前任务跑内置确定性执行器 (recon/plan/verification/correlation/report 等流程性任务推荐); 结果仍需 task_complete 过门禁",
           _RunBuiltin),
        mk(knowledge_note_add, "knowledge_note_add",
           "沉淀可复用教训 (report 门禁要求有发现的角色必须有 note)", _KnowledgeNote),
        mk(freeattack_round_record, "freeattack_round_record",
           "记录一轮自由攻击探索 (freeattack-001 门禁要求至少一轮)", _FreeattackRound),
        mk(asset_update, "asset_update",
           "资产标终态: tested (验证结论) / blocked (阻塞原因)", _AssetUpdate),
        mk(chain_list, "chain_list",
           "攻击路径与每环节验证步骤清单 (correlation 后/自由攻击前查看可验证链)"),
        mk(chain_update, "chain_update",
           "推进攻击路径状态: 前置真实验证过→validated, 不可链→blocked/closed", _ChainUpdate),
    ]


def build_workflow_prompt(repo: StateRepo, ws: Path) -> str:
    proj = build_projection(repo, ws)
    run = repo.get_run()
    target = run["target_url"] if run else "(未初始化)"
    # 用 replace 而不是 str.format: 提示词里带 JSON 示例, 字面花括号会被 format 当成
    # 占位符 (曾经 KeyError: '"pairs"')。这里只需要替换两个已知占位符。
    prompt = (WORKFLOW_PROMPT_TEMPLATE
              .replace("{projection}", render(proj))
              .replace("{target}", target))
    return prompt + _experience_block(repo)


def _experience_block(repo) -> str:
    """跨项目经验 (实现在 core.experience.prompt_block, 会话提示词共用同一段)。"""
    from rangers.core import experience
    return experience.prompt_block(repo)
