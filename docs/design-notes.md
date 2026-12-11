# 上下文与成本优化：成熟产品的做法与 Rangers 对照

> 调研时间 2026-11。来源：Claude Code 压缩管线（社区逆向 + 官方行为）、OpenHands Context Condenser、
> Manus 上下文工程、Anthropic context engineering、Chroma "context rot"、Datadog 2026 报告等。
> 原则：**不设硬性预算中断**；只做无损/可恢复的压缩与缓存优化。

## 1. 分层压缩（Claude Code 的五层，从便宜到昂贵）

| 层 | 做法 | 代价 | 是否破坏缓存 |
|---|---|---|---|
| L1 大结果落盘 | 单条工具结果 > ~50K 字符 → 写盘，上下文只留 ~2KB 预览 + 路径 | 0 | 否 |
| L2 微压缩（热缓存） | 服务端 `cache_edits` 按 `tool_use_id` 删除旧工具结果，本地消息不变 | 0 | **否**（关键） |
| L2' 微压缩（冷缓存） | 距上次回复 > 阈值（缓存已过期）→ 直接替换为 `[Old tool result content cleared]` | 0 | 是（反正已冷） |
| L3 会话记忆 | 后台 agent 持续维护结构化笔记，压缩时直接当摘要 | 0 | 是 |
| L4 Context Collapse | ~90% 时做"投影视图"，原消息不动、可回滚 | 0 | 是 |
| L5 Autocompact | fork 一个 agent 写 9 段式摘要（意图/文件/错误/待办…），摘要前的 CoT 会被剥离 | 1 次 LLM | 是 |

微压缩的实测参数（社区逆向，可作默认值参考）：

```text
保留最近 3 条工具结果全文
保护最近 40K tokens 的工具结果窗口
可清理量 > 20K tokens 才值得动手
```

压缩后**必须重建**（否则模型会重读文件/自相矛盾）：重新注入最近读过的 5 个文件、激活的 skills、计划、工具清单。

另一个关键细节：**摘要调用复用主对话的 system prompt + 前缀**，只把"请总结"作为最后一条 user 消息追加——否则缓存全失效（他们测过：换 system prompt 导致 98% cache miss）。

## 2. OpenHands：按事件数、滚动摘要、便宜模型

- 阈值不是 token，而是**事件数**（默认 100 条），保留头部 `keep_first`；
- 压缩后裁到 `max_size // 2`；
- 只对"被丢弃的中段"做摘要，并与上一版摘要合并（rolling summary），不是每次重读全文；
- 摘要用**便宜的 condenser 模型**（gpt-4o-mini 级），不占主模型；
- 观测掩码（observation masking）每步都跑，浏览器输出直接替换为 "Visited URL …"。

效果：单轮成本最多降 2×，长会话从二次增长变成线性；SWE-bench 上 54% vs 基线 53%（不掉分）。

## 3. Manus：KV-cache 命中率是第一指标

- Agent 输入/输出比约 **100:1**，成本几乎全在"重读上下文"；
- 缓存 token $0.30/MTok vs 未缓存 $3/MTok（10 倍差）；
- 因此：**只追加、不改写前缀**；工具列表**用掩码而不是增删**；不在开头放时间戳；
- **文件系统即上下文**：保留 URL/路径就能丢正文（可恢复压缩，无损）；
- **Recitation**：把 todo/plan 反复写回上下文的**末尾**（注意力最强处）；
- **保留失败**：失败动作和报错留在上下文里，模型才不会重犯。

## 4. 行业数据（用于判断优先级）

- Datadog 2026：**系统提示词占生产输入 token 的 69%**，是最贵且最少被优化的部分；
- Prompt caching 可省 50–90% 输入成本，但 72% 的团队没用；
- Chroma：18 个前沿模型在长度增加时**全部**退化（context rot），最后 20K token 伤害最大；
- 延迟真相：**减少串行调用 > 换更快的模型**；prefill 占 TTFT 大头，缓存命中 100K 从 11.5s → 2.4s；
- 路由：RouteLLM 用 14% 的强模型调用保住 95% 质量。

## 5. Rangers 现状对照

| 能力 | 现状 | 差距 |
|---|---|---|
| 旧工具输出 | 超过最近 6 条折成一行 + `tool_result_read` 回读 | ✅ 已有（批量折叠，保护缓存前缀） |
| 历史 reasoning | 发送前全部剥离（界面仍可见） | ✅ 已有 |
| 压缩触发 | 窗口 95% 触发，保留最近 24 条 | ✅ 已修（原先找不到边界会静默放弃） |
| 工具列表 | 按车道增删 | ⚠️ 会破坏缓存（Manus 建议掩码而非移除） |
| 系统提示 | 每轮重算投影 | ⚠️ 体积大（路由/参数/计划全量） |
| 缓存观测 | 无 `cache_read` 记录 | ❌ 无法证明省了多少 |
| 会话记忆 | checkpoint + facts | ⚠️ 未用于压缩（仍靠截断） |
| 大结果落盘 | 8000 字符截断 + 落库 | ✅ 等价 L1 |
| 摘要压缩 | 无 | ❌ 未实现（当前是"丢旧消息"，不是摘要） |

## 6. 下一步（按收益/风险排序，均不设预算中断）

1. **投影瘦身**：system prompt 只放"当前阶段需要的"路由/参数摘要（Top N + 计数），别全量。目标：29KB → 8KB。
2. **工具掩码**：阶段切换时不重建工具列表，改为固定 schema + 运行时说明"本阶段只用 X"。保护前缀缓存。
3. **缓存观测**：记录 `cache_read/creation`，算真实命中率（DeepSeek 在 usage 里给 `prompt_cache_hit_tokens`）。
4. **滚动会话记忆**：每 N 步把"目标/已确认/待办/踩坑"写成结构化 note，压缩时用它替代"直接丢消息"。
5. **摘要压缩（替代截断）**：真到 95% 时用**便宜模型**对中段做 9 段式摘要，保留最近文件/计划，压缩后重建。
6. **缓存友好的压缩时机**：只在"距上次调用 > 10 分钟（缓存已冷）"或"跨阶段"时改历史，避免热缓存下频繁重写前缀。
7. **速度**：独立工具并行（已有 safe_reads 并行）；分类/摘要走弱模型（已有分类器）；流式只用于用户可见回合。

## 7. 反面清单（别做）

- ❌ 每步滑动窗口折叠（每条都改前缀 → 缓存全废）→ 改批量折叠（已做）
- ❌ 为了省 token 改 system prompt 做摘要（缓存 miss 98%）
- ❌ 摘要保留 CoT（浪费 token，剥掉只留结论）
- ❌ 压缩后不重建文件/计划（模型会重读、甚至自相矛盾）
- ❌ 用硬预算中断长任务（会毁掉正在推进的工作）

---

# 二、2026-11 补充调研：压缩算法与"能不能压"的证据

## 8. 压缩方法全景（按风险从低到高）

| 方法 | 代表 | 典型压缩比 | 质量风险 | 适用 |
|---|---|---|---|---|
| 大结果落盘 + 占位符 | Claude Code | 90%+（单条） | 极低（可回读） | 工具输出、日志 |
| 前缀/微压缩 | Claude Code cache_edits | 10–50K tokens/轮 | 低 | 旧工具结果 |
| 结构化摘要 | Claude Code 9 段、OpenHands | 60–80% | 中（丢细节） | 长对话 |
| 子 Agent 隔离 | Anthropic 多智能体 | 90%+（回传 1–2K） | 中（信息筛选） | 研究/并行探索 |
| 文件即上下文 | Manus | 无限 | 低（可恢复） | 网页/文档/中间产物 |
| Code Mode | dsh / CodeAct | 80–95% | 低（中间数据不出执行环境） | 批量请求、数据处理 |
| Token 级压缩 | LLMLingua / LongLLMLingua | 4–20× | **高** | 仅 prose/RAG |
| 语义索引/检索 | Cursor | — | 低 | 代码库、知识库 |

## 9. 为什么"token 级压缩"不能用在 Agent 上

- LLMLingua-2 压 53%，但 **1/8 的决策被改变**（Distil 决策等价基准）；
- 激进压缩把 SWE-bench pass@1 从 **52% 打到 16%**；
- 工具定义被压缩后，参数准确率掉 **5–10 个点**；
- 结论：**代码、报错、工具调用参数必须逐字保留**；只有 prose、重复日志、闲聊可以压。
- 生产环境的合理区间是 4–10×，20× 是峰值不是常态。

## 10. Rangers 现状（2026-11-22 凌晨）

已实现：

| 能力 | 实现 | 参数 |
|---|---|---|
| 源头控水 | 单条 >4000 字符 → 结构化摘要（条数/字段/样例 ≤1.2KB）+ 回读指针；原文完整落库 | 4000 |
| 旧输出清理 | 批量折叠为 `[已清空] + execution_id` | 最近 6 条保留全文，攒 8 条折一次 |
| 历史 reasoning | 发送前全部剥离（界面仍可见） | 全量 |
| 旧正文/参数 | 最近 10 条保留，其余压到 400/200 字 | 批量 8 条 |
| 压缩触发 | 成本线 300K **或** 窗口 95%（冷缓存优化） | 300K / 95% |
| 压缩保留 | 最近 32 条 + 静态提示 | 32 |
| 状态卡 | 每步末尾注入：目标/进度/已确认/待办/计划/已排除/约束/错误/最近流量 | ≈600–1600 字 |
| Code Mode | `run_script(mode=batch)`：`http()`+`save()`+`emit()`，中间数据不回上下文 | 摘要 ≤2000 字 |
| 前缀缓存 | system prompt 按车道冻结；状态卡放末尾；折叠批量进行 | — |
| 缓存观测 | `llm.cache` 记录 hit/miss（chat + responses） | — |

尚未实现：

1. **压缩后回灌"最近文件/技能/计划"**：我们现在回灌状态卡，但没有"最近读过的文件内容"；
2. **九段摘要的最后一公里**：错误与修复只有 3 条，没有"修好之后怎么好的"；
3. **子 Agent 隔离**：长探索仍在主上下文里跑；
4. **检索式记忆**：`history_search` 是关键词，不是语义检索。

## 11. 优先级建议

1. **不要上 LLMLingua**（会伤工具调用，证据见 §9）；
2. 把 `keep` 从 32 提到 48，或把成本线提到 400K，降低压缩频率；
3. 压缩后回灌"最近 3 条流量原文摘要 + 当前计划前 5 项"（成本低，防重复）；
4. 长探索任务改用子 Agent，回传 1–2K 摘要（对齐 Anthropic 的做法）。


## 12. 源头控水（2026-11-23）

做法：在**工具返回的那一刻**（`core/runtime.py::execute_tool`）判定，不是事后折叠。

```text
<= 4000 字符   原样进上下文
>  4000 字符   只进 {digest, total_characters, execution_id, next}
digest 内容    结构信号: {count=423, items=[list 80 of {id,node,class,status} e.g. {...}]}
               —— 条数、字段名、一条样例都看得见；正文类字段(body/content/stdout)保留 800 字
原文去哪       完整写进 tool_execution.result_json，tool_result_read(query=...) 分段回读
```

为什么不是"留前 2KB 原文"：模型靠**结构**决定下一步（多少条、有哪些字段、状态码），
而不是靠前 2KB 的字符流。保留结构 + 一条样例，通常就不需要回读了。

真实库测算：

```text
target.example.com (452 次调用, 41 次触发)   865KB → 412KB   降 52%
twst/2  (158 次调用,  8 次触发)  234KB → 194KB   降 17%
典型: list_surface 17.6KB → 152 字符；plan_list 18KB → 276 字符
```

注意：新任务的平均单条输出只有 1.5KB，所以降幅取决于工具形态；
真正的收益在"列表类/审计类工具"（list_surface / plan_list / run_builtin / evidence_read）。

## 13. 缓存工程对照（2026-11-23 第二篇调研）

两篇实测文章的共同结论：**prefix cache 是字符级完全匹配，且工具定义排在第 0 位**。
所以命中率高低只看一件事——我们有没有在中途改前缀。

| 断点原因 | 之前 | 现在 |
|---|---|---|
| 工具表随 `tool_search` / 认领任务增长 | 每次增长作废整段前缀 | **第一轮绑全 profile 工具，之后只增消息不增工具**；越界调用在运行时拒绝 |
| 系统提示带 `claimed_id` | 每认领一次重建 | 只随 profile 变；当前任务移入末尾状态卡 |
| 车道切换 | 换车道 = 换 schema | schema 固定，车道提示放末尾 + 执行期拦截 |
| 状态卡每步重发 | 内容变即扰动尾部 | 指纹去重：没变就不发 |
| 压缩/折叠 | 每 8 步折一次 | 只在压缩点做一次（`fold_midhistory=false`） |

新增**前缀审计**（`llm.cache_break` 事件 + 一次提示）：

```text
工具定义变了(请求第 0 位) — 整段前缀作废
系统提示变了 — 历史前缀作废
历史第 N 条被改写(非追加) — 其后全部作废
历史被截短 421 → 32 条
```

只在"我们自己改了前缀"时记录，用于解释命中率下降——命中率由厂商决定，
但"是不是我们自己的锅"必须可查。

缓存计费字段三种口径都识别：`prompt_cache_hit_tokens`(DeepSeek) /
`prompt_tokens_details.cached_tokens`(OpenAI·通义) / `input_token_details.cache_read`。

### 代价（如实记录）

工具 schema 从"首轮 12 个"变成"稳定 66 个"，约 25.8KB ≈ 8.6K tokens/次。
它永远在位置 0 且不变 → 全额命中（0.025 元/M ≈ 0.0002 元/次）；
换来的是"工具增删导致整段前缀作废"这一最大断点消失。这 8.6K 也计入窗口，
所以压缩线要按"含工具"的体量算（当前 30 万足够）。

## 14. 2026-11-24：压缩"每轮重压"与角色错位（实测复盘）

上一轮实测：一个工作区 4 分钟内 **42 次 `ctx.compacted`、67 次 `llm.cache_break`**，
单次请求 48K tokens 里只命中 29K（≈60%）。查下来是两个**结构性**问题，不是阈值没调好。

### 14.1 恢复点写的是压缩前的历史

`run_agent` 里原来是：

```python
save_checkpoint(list(state["messages"]) + [ai])   # ← 全量
if 压缩发生了: return {"messages": [RemoveMessage(...), note, ai]}
```

state 被压缩了，但 `session_message`（恢复点）里仍是全量；下一轮
`chat_service` 用 `load_checkpoint()` 起手，历史**又变回 400 条** →
重新压一次（`dropped=377` 每次都一样）、前缀每轮重变。

改成压缩后再存一次（用 state 里 id 过滤 + note + 本轮 AI 回复）：

```python
kept = [m for m in state["messages"] if m.id not in drop] + [note]
save_checkpoint(kept + [ai])
```

守卫：`test_compaction_checkpoint_is_the_compacted_history`、
`test_second_turn_starts_from_compacted_history`（第二轮 `ctx.compacted` 必须仍是 1）。

### 14.2 角色 / 车道跟着"任意阶段的 claimed"走

真实事故：`domain` 的 retest 被 completeness 重开（`reopened`），而
`completeness-001` 还是 `claimed`。于是：

- `knowledge.current_role()` 返回 `completeness-agent` → `knowledge_prepare()`
  只加载那 2 篇；`task_next` 要 `auth-agent` 的 8 篇 → **永久拦截**；
- `lane_for()` 按 completeness 收窄成 `state/workflow/facts` → 手上这件活
  连 `http_request` / `record_ledger` 都调不动。

两处都改成**只认当前阶段**，并且和 `task_next` 共用同一个判定 `dag.next_task(repo)`：

| 函数 | 旧 | 新 |
|---|---|---|
| `task_next` | `ordered_tasks(tasks)[0]` | `dag.next_task(repo)`（已认领则"继续"，不重复 claim） |
| `current_role` | 任意阶段 claimed → 阶段首个待办 | `dag.next_task(repo)["role"]` |
| `lane_for` | 任意阶段 claimed 恰好 1 个 | 当前阶段 claimed 恰好 1 个，否则不收紧 |

配套：`knowledge_prepare(role="")` 现在可以显式指定角色；被门禁拦住时
hint 直接写 `knowledge_prepare(role='auth-agent')`，避免模型空调用三次后去申请跳过。

### 14.3 待审批卡片没有按钮（UI）

`tables/card` 里的 `{"kind":"approval"}` 只渲染成一行字，点开预览返回
"暂不支持该类型预览" —— Agent 唯一的合法出口（申请跳过）用户批不了，流程死锁。
现在卡片与预览抽屉都带「✅ 允许跳过 / ❌ 拒绝」，直接打
`/skip-requests/{id}/decide`，决策后卡片就地显示结果。

## 15. 2026-11-24 第二轮实测：命中率其实是 93%，不是 60%

重启后跑了一轮（21 次工具调用）。**压缩 0 次**（上一轮 42 次），但 `llm.cache`
显示命中率还是 60%，于是查了原始 usage。

### 15.1 是我们自己的口径错了

同一次请求，`llm.cache` 记的是 hit=42,752 / miss=27,590（60%），而厂商 `usage`
里是 `input_tokens=45,679`、`cache_read=42,752` → **真实 93.6%**。

原因：`prompt_cache_miss_tokens` 取不到时，代码用 `estimated_input - cache_hit`
兜底，而 `estimate_tokens` 当时把 157KB 正文估成 70,342 tokens（真实 45,679，
高估 54%）。分母虚胖，命中率就被算低了一半。

两处修正：

| 位置 | 之前 | 现在 |
|---|---|---|
| `llm.cache` 分母 | 我们的估算 | `usage_metadata.input_tokens`（厂商回的真实值） |
| `estimate_tokens` | `ascii/3 + 中文×1.5` | `ascii/4 + 中文×1.1`（实测偏差 ~11%） |

估算校准的副作用是好的：压缩线按估算算，以前 0.7×窗口 实际只到真实 46% 就压，
现在对应真实 ~63%，压缩更少、更准。

### 15.2 每步 `cache_break` 也是误报

`_prefix_signature` 只排除了带 `LATE_MARKER` 的尾部块，但 `call_model` 里还有一块
"workspace records / 状态卡 / 车道" 的注入块（前缀不同），于是每步都被判成
"历史第 N 条被改写"。现在尾部注入块统一打 `additional_kwargs.rangers_ephemeral`
（不上线、不影响请求），指纹计算排除它 → 纯追加时不再报警。

### 15.3 剩下的是真实业务缺口

复测链路通了（领取 → 准备 auth 8 篇 → 复测完成 → 任务 done），但 completeness
仍报缺口：该 plan 项里还有一条 `vertical-privilege-escalation = error` 的旧台账
（`changeRole.mvc` 需要真实登录态的 HttpSession，JWT 不够）。复测只补了
`anonymous-access = negative`，所以那一项永远 unresolved。

改进（不降低质量门禁，只把话说清楚）：

- 复测任务标题点名未判定技术：`Retest plan item ... — 未判定技术: xxx (用 record_ledger 给终态)`；
- `completeness_gate` 的报错也点名技术，并给出出口：
  `applicability_declare(item_id, reason, evidence)` 或让用户提供凭证/豁免。

## 16. 2026-11-25：把命中率搬到输入框上（`⚡ 缓存 xx%`）

命中率此前只在「用量」页里，跑流程时看不见；出了问题也只能事后翻事件表。现在
输入区底栏、`full` 胶囊右边常驻一颗：

| 状态 | 显示 | 含义 |
|---|---|---|
| 绿 | `⚡ 缓存 93%` | 前缀稳定（≥85%），缓存正常命中 |
| 黄 | `⚡ 缓存 71%` | 60~85%，有东西在改前缀（压缩/状态块/工具表） |
| 红 | `⚡ 缓存 32%` | <60%，基本没吃到缓存 |
| 黄 | `⚡ 冷启动` | 本次一次都没命中：刚重启、刚压缩、或工具定义变了 |

数据来源与刷新：

- 打开界面：`GET /chat/activity` 多带一个 `cache`（`core.diagnostics.cache_summary`，
  只统计带 `input_tokens` 的新事件，最近 200 条）；
- 运行中：`call_model` 除了写 `llm.cache` 事件，还 `get_stream_writer()(("cache", …))`，
  `chat_service._astream` 转成 SSE `cache` 事件 → 胶囊即时更新（不落盘进活动日志，
  避免重放时重复计数）；
- 点一下胶囊 → toast 出「最近一次 / 最近 20 次 / 累计」三个数。

2026-11-25 实测（`projects/target.example.com`，114 次请求）：最近一次 93.6%、最近 20 次 93.5%、
全窗口 87.4%（差值来自每次重启的那一次冷启动 0%）；`projects/ctf/1` 最近 20 次 98.0%。


## 17. 2026-11-25：tenant-isolation 为什么一直说"身份未绑定"

`f-1f419edaa5c2`（用户列表接口 `keywords.code` 跨租户）连续 6 次 candidate，理由始终是
`Session identity is not bound to the baseline tenant`。agent 从这行字反推出"身份格式不对"，
先后把 identity 改成 `qa_pt_admin01`、`qa_pt_admin01@租户码`、纯租户码，全部无效。

### 17.1 真因：`owner` 读到了响应信封里的 `code: 0`

判据原来是：

```python
owner = _pointer(pairs[0][0]["body"], owner_pointer)   # owner_pointer="/code"
if _pointer(identity_read["body"], identity_pointer) != owner: raise ...
```

这套 API 的响应信封长这样：`{"code": 0, "msg": "success", "data": {...}}`。agent 写的
`/code` 命中信封的 `code: 0`，于是 `owner=0`；之后**无论身份怎么改**都不可能等于 0，
它就永远卡在同一句上。而 `_pointer` 抛 KeyError 时会被 `evaluate` 兜成 candidate，
reason 只有 `'code'` 之类的碎片 —— 信息和方向都是错的。

### 17.2 改法：租户归属用"已校验的 control_value"，指针只是读值方式

`_declared_mutation_pairs()` 本来就用 `mutate()` 反推过：`control_value` **就是**基线请求里
那个参数的值。所以拿它当"基线属于哪个租户"，比让模型猜 JSON 路径可靠得多：

| 检查 | 之前 | 现在 |
|---|---|---|
| owner 取值 | 只认 `owner_pointer` | `owner_value`/`baseline_tenant`/`control_value` 优先，指针兜底 |
| 基线属于本租户 | 指针相等 | 指针相等 **或** 响应里出现 owner |
| 探针越界 | 指针相等 | 指针相等 **或** 响应里出现 owner（出现就说明没越界） |
| 条数 | 指针必须是数字 | 指针指向列表时取 `len()`；取不到时退 `probe_records` / `probe_value` 是否出现 |

`_pointer` 的容错版 `_try_pointer` 返回 `(值, 错误说明)`，所有报错都带上"期望什么、
从哪来、实际读到什么、响应形状"，例如：

```
Session identity is not bound to the baseline tenant — identity traffic t-ad98… at
'/data/data/0/code' → '41fef2…', expected 'ffff…' (from owner_value); body {data}
```

### 17.3 顺带：object-access 认 `user@tenant`

同一个身份判定原来用字符串全等，`alice@t1` ≠ `alice` 会被判"身份未建立"。现在按
`@` 前的账号段比较；"两个不同身份"也改成比较两条会话的账号段（同账号换租户仍算同一个）。

### 17.4 结果

用工作区里**已记录的那份证据**回放：`confirmed`（不需要重发任何请求）。该 finding 已按
这份证据落定。测试：`test_tenant_isolation_ignores_pointer_that_hits_the_envelope`、
`..._error_says_what_it_read`、`test_object_access_accepts_user_at_tenant_identity` 等。


## 18. 2026-11-25：同一类问题的全量排查

把"输入/路径写错, 却被判成证据不成立"这一类问题在代码里过了一遍, 共 8 处, 都已修:

| # | 位置 | 症状 | 修法 |
|---|---|---|---|
| 1 | `evaluate` 的 sql-boolean / object-access / policy / business-logic | 指针读不到 → `KeyError` 被兜成 candidate, reason 只剩 `'id'` | 统一走 `_read_at(body, pointer, what=…, traffic=…)`, 报错带指针/错误/响应形状 |
| 2 | `_declared_mutation_pairs` | 返回 bool, 调用方只写"必须只改一个参数" | 改 `_mutation_pairs_problem` 返回具体原因: pair #N、字段名、是没找到还是值不对还是改了别的 |
| 3 | `unauth-read` | `records_pointer` 写错被当成"0 条", 报"未达量级" | 单独报"路径读不到 + 响应形状" |
| 4 | sql-time / 会话样本 | "measurements required" 不说哪一条 | 列出缺 `elapsed_ms` 的 traffic id; 401/403 也点名 |
| 5 | `core.requests.mutate` | `keywords.code` 只认字面 key → "JSON path not found" | 字面优先, 再按点号拆嵌套; 报错列出顶层 key |
| 6 | `tools.sessions.create_session` | `Cookie: a=1` 前缀、Set-Cookie 属性被当成 cookie 名 → 会话静默不可用 | 统一解析, 返回 skipped/warning |
| 7 | `protocol_tools.session_check` | 只回 `valid: false` | 回 `status`/`matched`/`detail`/`excerpt` |
| 8 | 报告门禁 vs 独立重放 | confirmed 缺 `evaluator=independent-replay` 就拦报告, 而 verification 只挑 candidate → 永远补不上 | `verification.replay_targets` 把"终态但缺重放"的也纳入; 独立重放可降级 (reproduced/rejected) |

另有配套修正: 熔断 (`validate_fails`) 原来比整句 reason, 新文案带流量 id/读到的值 →
同一错误换个样本就重新计数、永不熔断。现在按 `_reason_key` (分隔线前半句 + 抹掉引号值)
比较, 熔断仍然有效。


## 19. 2026-11-25："测不了"不能变成"无限复测"

用户问得很准：*说了 SQL 会被封号，会不会因为测不了而生成复测任务，然后又被封、卡住？*
答案是**会**，而且 423 条复测任务就是这么来的：

```
WAF 断流 → 台账记 error (不是终态) → completeness 判"未判定" → 生成复测任务
        → 复测再撞同一个被封的目标 → 再记 error → ...
```

更糟的是 blocked 不算终态，`next_task` 会把它当待办再发一次；一次封禁能被 400 多个
任务各自续一遍。

### 19.1 三道闸

| 位置 | 之前 | 现在 |
|---|---|---|
| `collab` 执行器 | ProbeBlocked → `_release_task` 放回 pending，3 次失败才 blocked | **立即 blocked**，不回队 |
| `collab` 连续拒连 | 无 | 连续 3 次 → `_stop` 整轮停派，`status.paused_reason` 说明原因 |
| `dag.next_task` | 取任何非终态（含 blocked） | **排除 blocked**，要重试必须显式 reopen |
| `agent_chat.task_next` | 无冷却 | 10 分钟内 ≥3 条 `domain.request-error` → 拒绝派任务并说明 |

被包装过的异常也认：执行器抛的 `ProbeBlocked` 常被包成
`RuntimeError("... ProbeBlocked(...)")`，只判 `isinstance` 会漏 → 按特征串再判一次
（`_is_target_refusal`）。

### 19.2 测不了的项怎么收尾（人来做，模型无权）

- `rangers reopen <ws> --stage domain --prefix coverage- --yes`：目标解封 / 换出口后批量放回；
- `rangers waive-batch <ws> --class sqli --reason "WAF 按 payload 封 IP" --actor <名字>`：
  按漏洞类**人工豁免**。豁免会同时把对应复测任务置 skipped —— 否则 blocked 会把阶段
  永远卡在 domain（`current_stage` 只认 done/skipped）。

### 19.3 报错要给出路

`completeness` 连续两次没进展时，现在直接写"N 个复测任务因目标拒绝停止"，
并给出上面两条命令，而不是只丢一段 gaps JSON。


## 20. 2026-11-26：跨工作区经验库（小样本 + 按需召回）

"越用越聪明"最容易走错的一步是**把过程都存下来**：上下文撑爆，还会把 A 站的结论
带进 B 站。这里只存"判断"，而且默认只注入 3 条。

### 20.1 条目长什么样

```
condition: 指纹/技术栈/WAF 特征      (≤200 字)
lesson:    一句话结论                (≤300 字)
tags:      召回用的标签              (由写入方给, 通常是技术指纹)
evidence:  可核查引用 (traffic/finding/task id, 至少 1 条)
hits/misses
```

存 `rangers-home/experience.sqlite`（可用 `RANGERS_HOME` 覆盖），跨工作区共用。

### 20.2 写入门槛

- `experience_note(condition, lesson, evidence)` 是**唯一**写入口：没有证据直接拒；
- 同一 (condition, lesson) 的 sha1 去重，重复调用返回已有条目；
- 每个工作区每天最多 5 条（事件计数）—— 防止把经验库当日志。

### 20.3 召回：只注入 top-3

- 按当前工作区的 `technology` 节点名做标签匹配 + 关键词打分
  （`score = 标签命中×3 + 关键词×2 + min(hits,5)×0.2 - misses×0.5`）；
- 命中结果写进**系统提示词末尾**（workflow 与 chat 两种提示词都加）：
  `# 过往经验 (跨项目, 仅供参考; 与本目标实测冲突时以实测为准)` + 最多 3 行 (每行 ≤100 字)
  + `(另有 N 条, 用 experience_search 按需查)`；
- 其余条目只能通过 `experience_search` 按需取，不进常驻上下文。

放在系统提示词而不是每次工具返回：前缀稳定，缓存不受影响，一次会话只付一次。

### 20.4 反证与归档

- `experience_feedback(id, useful=false)` → `misses+1`；`misses - hits >= 2` 立即归档；
- `rangers experience prune`：再归档"90 天没命中过且 hits=0"的条目；
- 归档只是 `status='archived'`，仍可 `--include-archived` 查看、人工恢复，不物理删除。

### 20.5 命令与工具

| 入口 | 用途 |
|---|---|
| `experience_note / experience_search / experience_feedback` | Agent 侧：沉淀 / 检索 / 反馈 |
| `rangers experience list [-q 关键词] [--tags a,b]` | 看记住了什么（含归档） |
| `rangers experience prune` | 归档失效条目 |

测试：`tests/test_experience.py`（8 条：证据门槛、去重、中文子串检索、指纹召回上限、
两次反证归档、闲置归档、两种提示词注入、工具每日上限）。


## 21. 2026-11-26：给 Agent 命令行（shell_run）

需求：让它能调外部工具（ffuf/nmap/sqlmap/git）、处理文件、读工作区外的材料。

### 21.1 和 run_script 的分工

| | run_script | shell_run |
|---|---|---|
| 跑什么 | 只能 Python | 任意命令 |
| cwd | 固定 `ws/tmp/scripts` | 默认 `ws`，可显式指定 |
| 权限 | normal 需批准 | 同左 |
| 额外 | batch 模式带 http/save/emit | 无（就是真实命令行） |

### 21.2 三道闸

1. **权限开关**：`script_run.get_permission(ws)`。`normal` 下不执行，只生成待批卡片
   （`kind="shell"`，界面复用脚本待批的【批准执行】按钮；批准端点按 kind 分派到
   `run_shell`）。`full` 直接跑。
2. **危险命令直接拒**：只拦"一次就把机器搞没"的（mkfs/format/diskpart/bcdedit/
   shutdown/reboot/`rm -rf /`/`dd if=`/`reg delete hklm` 等）。**不做宽泛关键词黑名单**——
   那只误伤正常命令，真实边界是权限开关 + 用户批准。
3. **可观测**：每次执行写 `shell.executed` 事件（命令、cwd、退出码、输出长度）；
   超时强杀进程树（Windows `taskkill /T /F`，POSIX `killpg`）；stdout/stderr 截断。

### 21.3 能力组与提示词

- 归入 `capabilities.GROUPS["script"]`，受车道纪律约束（injection 车道有 script 组）；
- 提示词里一句话说明用途与"普通权限会转待批卡片，别绕过它手工拼"。

### 21.4 风险与边界（必须说清）

full 权限 = 本机任意命令。除了上面那几条"毁机器"的，其余不拦：它能读工作区外的文件
（`type xxx.md`）、能装包、能改文件。这是用户显式要求的能力，不是默认开启的功能，
所以在 UI 上仍然是那个 `🛡 full` 开关在管。

测试：`tests/test_shell.py`（4 条：执行取输出、危险命令拒、超时强杀、普通权限转待批）+
`tests/test_desktop.py::test_shell_pending_approval_executes`（批准后真的执行）。


## 22. 2026-11-27：脚本失败必须给原因

日志里 13 次 `run_script` 失败都是 `{"ok": false, "code": 1, "error": null}`,
原因只躺在一整段 stderr 里 —— 模型看到 `ok:false` 却不知道错在哪, 只能重跑。

改法: `_failure_reason(stderr, code)` 取 stderr **最后一条有内容的行**
(traceback 的异常行在最后, 如 `ValueError: boom`), 跳过纯 caret/波浪线装饰行;
stderr 为空时回退 `exit code N`。`run_batch` 也把 error 透传, `run_script` 工具
返回体加上 `error` 字段。

```diff
- {"ok": false, "code": 1, "error": null, "stderr": "Traceback ...\nValueError: boom"}
+ {"ok": false, "code": 1, "error": "ValueError: boom", "stderr": "Traceback ..."}
```

测试: `test_failure_puts_last_stderr_line_into_error`、`..._without_stderr_reports_exit_code`、
`..._skips_decorative_caret_lines`、`test_batch_failure_carries_error`。


## 23. 2026-11-27：工具集常驻 + 系统提示按阶段重建

### 23.1 问题

日志里 436 次 LLM 调用中, **56 次整段前缀作废**: 34 次"工具定义变了(请求第 0 位)",
22 次"系统提示变了"。按每次 8.7 万 token 全价算 ≈ 490 万 token, 占全部未命中的 39%,
命中率只有 80.3% (正常应 90%+)。

根因不是 `tool_search` (那条早改成"一次绑全、执行期拦"), 而是**装配时按模式分支**:

```python
if workflow:
    tools = tools + make_workflow_tools(...)   # 工具定义(第 0 位)变
    prompt = build_workflow_prompt(...)        # 系统提示(第 1 位)变
```

用户在"直接说需求"和"继续/走流程"之间切换一次, 这两处同时变, 后面几十万 token 全部重算。

### 23.2 改法

| 位置 | 之前 | 现在 |
|---|---|---|
| 工具装配 | 只有 workflow 模式加流程工具 | **始终加**, 用不用由提示词/车道决定 |
| 系统提示 | 按 `workflow` 二选一 | 执行型 profile 一律流程版, 其它 profile 一律通用版 |
| `system_key` | `{workflow/chat}:{groups}` | `_system_key_for()` = `{阶段}:{groups}` |

模式差异不再写进前缀: 已有末尾 `# Turn scope: single instruction` 块 (goal_scope 驱动)
承担这件事 —— 中途我加过一个 `[本轮模式]` 块, 发现与它重复, 已删除。

### 23.3 预期与验证

- 切模式不再触发重建; 只有阶段推进 (surface→cve→...) 才重建, 一天个位数;
- 次日看两个数: `llm.cache_break` 次数 (应从 56 降到 ≤5), `llm.cache` 命中率 (80% → 90%+);
- `system_key` 里带阶段: 阶段内投影可能略旧, 当前任务/进度由末尾状态卡 (每步更新) 承担。

测试: `tests/test_prompt_cache.py` 3 条 —— 两种模式都挂流程工具、系统键只跟阶段、
执行型 profile 不再走"按模式选提示"的分支。


## 24. 2026-12-04：命令拦截规则 + 低危先测

目标：给 agent 更多自由度（不靠人点卡片），但把"不可逆"的动作挡在执行前。

### 24.1 命令拦截（core/command_rules.py）

- 规则 = `{id, name, priority, pattern(正则), enabled, note}`, 按优先级降序逐条匹配,
  **首条命中即拒**;
- 内置 17 条: 递归删除/删系统目录/Windows 递归删/mkfs/dd/fork 炸弹/关机/杀全部进程/
  磁盘擦除/清防火墙/DROP/TRUNCATE/Mongo drop/Redis FLUSH/批量清空接口/数据外泄管道;
- 存储 `rangers_home/command_rules.json`（内置 + 用户覆盖，可增删启停）;
- 命中回 `blocked_by{id,name,note}`, agent 与用户都能看到理由，不静默拦截;
- 设置页新增「命令拦截」标签：列表/启停/删除/新增。

**刻意没做的**：`/delete` 这类"删除类接口路径"默认**不拦**（规则里 `enabled: false`）。
渗透测试本来就要打 DELETE 接口，一刀切会把正常用例挡掉；担心误删就手动打开。

### 24.2 低危先测（dag.DOMAIN_ORDER）

```
旧: injection → auth → file → business → poc
新: auth → business → file → poc → injection
```

依据是实测：SQL 元字符最容易触发 WAF 按 payload 签名封 IP，提前封了后面什么都测不了
（这单 423 条复测任务就是这么废掉的）。注入/SSRF 这类"特征明显"的放到最后。

测试：`tests/test_command_rules.py` 8 条 + `test_task_capabilities` 新增顺序断言 +
`test_desktop` 规则接口 1 条。


## 25. 2026-12-04：双入口（任务模式 / 对话模式）

之前两种模式挤在一个 graph 里, 靠 `goal_scope` 每轮切换 —— 切一次工具集和系统提示
同时变, 一天 56 次前缀作废, 提示词还得自己"纠正"自己。现在按**工作区**分:

### 25.1 判定标准

有没有 `mission.json` (委托书)。有 = 任务模式, 没有 = 对话模式。不是每轮判断, 所以
不破坏缓存; `system_key` = `{阶段}:{profile}:{mode}` (+ mission.updated_at)。

### 25.2 任务模式

- 新建渗透任务时填「本次目标 / 禁止项」→ `core/mission.py` 落 `mission.json`
  (目标/范围/禁止项/凭证/预算/交付物);
- `build_task_agent()` = `build_chat_agent(mode="mission")`, 强制 workflow;
- 委托书注入系统提示 (目标/禁止项/预算/交付物), 每次会话自动带上;
- 桌面端: 有 mission 时 `workflow=True`, 点「▶ 开始执行」即自动续推;
- 总览页顶部显示委托书; 没有 mission 时显示「对话模式」。

### 25.3 对话模式

- 用**通用提示** (`build_system_prompt`), 不带 task_next/门禁话术;
- 工具照旧全开 (含 task_*), 但不按流程推进 —— 提示里明确"说到哪测到哪";
- 想转成任务模式: 调 `POST /api/tasks/{ws}/mission` 或重新建任务时填目标。

### 25.4 刻意没做

- **自动审批**: 流程内动作 (claim/complete/换技术) 本来就自动; 结论性动作
  (confirmed/免测/报告) 仍走门禁与人工卡片 —— 否则报告的可信度归零。
- 对话模式的工具裁剪: 保留全量, 靠提示与车道约束, 不靠"不给工具"。

测试: `tests/test_mission.py` 7 条 (委托书/提示注入/模式隔离/强制流程) +
`test_desktop::test_create_task_with_mission` + 受顺序变化影响的 6 条既有用例已按新顺序修正。


## 26. 2026-12-06：抄 上游平台（密钥→动作 / 端点提取 / 派活注入）

母项目 `上游平台` 没有小程序专项流程, 它的价值在**产出之后怎么用**。抄了三件:

### 26.1 密钥 → 待验证线索 (core/secret_actions.py)

- 表 `secret_lead`: kind/label/file/context/action/risk/status/evidence;
- `ACTIONS` 写死"类型 → 怎么验"(换 token / 验 AK / 连库只读 / 试 firebase `.json`);
- 小程序分析与 `js_analyze` 都会 `record()`, 同一 (kind,value) 只落一次;
- 工具 `secret_leads` / `secret_lead_close`(必须给证据), `flow_status` 带未验数;
- 提示词: "只把密钥写进报告, 等于没测"。

### 26.2 端点提取 (core/jsendpoints.py)

- `${id}` / `{id}` → `:id`; 结构化路由 (`url/path/api/route`); `axios.delete(...)` 方法归属;
- baseURL 合并**只拼根相对路径**, 且跳过 `/api|/v1|/admin|...` (避免 `/prod-api/prod-api`);
- 过滤静态资源与 `/pages/`; 去 query 去重;
- `js_analyze` 用新提取器, 返回 `endpoints`(带 method)。

### 26.3 派活注入 (planning.pending_for_role)

- `task_next` 返回 `must_test`: 该角色还没测的计划项 (≤12 条, 带 class/node/depth);
- 已 tested/skipped 的不再出现 (退出 Encore 提醒, 避免重复)。

测试: secret_actions 3 条 + jsendpoints 6 条 + pending_for_role 1 条 + 小程序线索 1 条断言。
