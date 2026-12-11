# Rangers

<p>
  <img alt="license" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="python" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="tests" src="https://img.shields.io/badge/tests-1316%20passed-brightgreen">
  <img alt="platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey">
</p>

**自主渗透测试 Agent**：把「信息收集 → 攻击面建模 → 按计划测试 → 独立重放验证 → 出报告」串成一条**可审计**的流水线。

Rangers 不是"一键扫站"脚本。它更关心一件事：**你怎么证明自己真的测过、而且测对了**。
每条结论都绑定真实请求（`traffic_id`），没测过的项不会被当成"没有漏洞"，报告门禁会拦住未闭合的计划项。

> English: an evidence-driven autonomous pentest agent for web targets — structured attack plan,
> per-technique test ledger, independent replay verification, and a desktop workbench.
> Authorized testing only.

![总览](docs/images/overview.png)

## 目录

- [为什么做这个](#为什么做这个)
- [核心能力](#核心能力)
- [界面](#界面)
- [信息收集与资产测绘](#信息收集与资产测绘)
- [小程序与移动端](#小程序与移动端)
- [架构](#架构)
- [工作流：九个阶段](#工作流九个阶段)
- [关键机制](#关键机制)
- [快速开始](#快速开始)
- [配置](#配置)
- [目录结构](#目录结构)
- [常见问题](#常见问题)
- [安全与合规](#安全与合规)
- [Roadmap](#roadmap)
- [许可](#许可)

## 为什么做这个

自动化渗透工具常见三个问题：

1. **只会报"可能"**：扫到一点回显就说存在注入，没有基线、没有对照、没有复现；
2. **测过和没测过混在一起**：报告里"未发现漏洞"，实际是"没测"；
3. **不可审计**：客户问"你怎么证明"，拿不出请求和响应。

Rangers 的解法是把渗透过程变成**计划 → 执行 → 台账 → 验证**四件事，并且用确定性门禁卡住：

- 没有攻击计划，不允许开始测试；
- 每测一个「攻击点 × 漏洞类 × 技术」，必须落一条台账（阴性也要记）；
- 声称测过某类漏洞，必须覆盖该类的核心手法，否则完成时被拒；
- 命中后必须换一条新请求独立复现，才允许标记 confirmed。

## 核心能力

| 模块 | 能力 |
|---|---|
| 信息收集 | 被动子域、指纹识别（Wappalyzer + FingerprintHub）、JS 资产抓取与端点提取、流量导入（HAR / Raw / Burp XML / 浏览器）、小程序解包 |
| 攻击面建模 | 路由、参数（query / body / cookie / header / path）、文件、技术组件；静态资源自动排除，避免污染覆盖分母 |
| 攻击计划 | 按「攻击面维度 × 维度取值」派生测试项：id 类参数自动拆成越权 / 注入 / XSS，非 GET 自动加业务逻辑 |
| 测试执行 | 注入（SQLi / XSS / SSTI / 命令注入 / 路径穿越）、鉴权与越权（IDOR / 角色）、文件（上传 / 下载 / 包含）、业务逻辑、组件 CVE、自由攻击 |
| 证据体系 | 每个请求落 `traffic` + `evidence`（请求/响应/耗时），台账绑定 `traffic_id` |
| 验证 | 独立重放（candidate → reproduced → confirmed）、结构化校验（object-access / role-manipulation / type-bypass 等） |
| 收尾 | 完整性对账、覆盖矩阵、注入深度门禁、攻击链关联、报告导出 |
| 工作台 | 任务看板、对话指挥、攻击面图、流量回放、漏洞详情、报告导出、Windows 安装包 |

## 界面

**漏洞详情**：请求头 / 请求体 / 响应头 / 响应体，全部是数据库里存的原始流量，不是重新构造的。

![漏洞详情](docs/images/finding-detail.png)

## 信息收集与资产测绘

信息收集不是"丢给子域工具跑一遍"，而是把结果**沉淀成可测试的资产**：

- **被动子域**：证书透明度、DNS 聚合、第三方数据源，去重后进资产表；
- **指纹**：Wappalyzer + FingerprintHub，识别 server / framework / 语言 / 中间件，直接关联 CVE；
- **JS 资产**：抓 bundle、提取接口（含 `"/api/x/"+id+"/y"` 拼接路径、baseURL 还原），产出可测试的路由；
- **流量导入**：HAR / Raw 请求 / Burp XML / 浏览器抓包，导入即建模（路由 + 参数 + 文件）；
- **测绘报告**：子域、端口、技术指纹、接口，一份可直接交付的资产清单。

![资产测绘报告](docs/images/recon-report.png)

> 采集到的每个资产都会进攻击面图；`recon` 阶段只负责"摸清"，不产生漏洞结论。

## 小程序与移动端

小程序是单独的资产形态：代码包里有接口、有密钥、有硬编码域名，但不在浏览器里。

- **解包**：读取 PC 微信缓存中的 `wxapkg`（支持分包），还原目录结构、页面与配置；
- **接口提取**：从 `app-service.js`、`config.js` 提取后端域名与路径，识别未上线/测试环境域名；
- **范围确认**：发现的 API 域名先列出来，由你确认授权后一键纳入 scope，再进入正常测试流程；
- **独立报告**：包信息（AppID / 版本 / 体积 / 分包）、API 资产、发现与结论。

![小程序报告](docs/images/miniapp-report.png)

移动端（APK/IPA）同样有专项模块：清单解析、组件与权限、硬编码密钥、明文流量。

## 架构

```
┌──────────────────────────── 桌面工作台 (FastAPI + Web) ────────────────────────────┐
│  任务看板 · 对话指挥 · 攻击面 · 流量 · 漏洞详情 · 报告 · 运行记录                     │
└───────────────────────────────────┬──────────────────────────────────────────────────┘
                                    │ HTTP / SSE
┌───────────────────────────────────▼──────────────────────────────────────────────────┐
│                            Agent 编排层 (LangGraph)                                   │
│  surface → cve → recon → plan → domain → completeness → verification → correlation → report │
│  角色: planner / injection / auth / file / business / poc / freeattack / verification ...  │
└───────────────────────────────────┬──────────────────────────────────────────────────┘
                                    │ 35 个工具
┌───────────────────────────────────▼──────────────────────────────────────────────────┐
│                              核心状态与纪律层                                          │
│  攻击面图 · 攻击计划 · 测试台账 · 覆盖矩阵 · 门禁 · 范围校验 · 审批 · 证据             │
│                      SQLite (WAL) 单文件状态库，可随工作区拷走                         │
└───────────────────────────────────┬──────────────────────────────────────────────────┘
                                    │
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
   HTTP / 流量回放             浏览器 (Playwright)          外部工具 (可选)
   scope · 会话 · 差分          走查 · XSS 验证              nmap · dirsearch · OCR
```

设计取向：

- **确定性优先**：能写成规则的不交给模型（计划派生、门禁、覆盖、验证判定）；
- **模型只做判断**：选择打哪个点、构造什么 payload、结果算不算；
- **状态可恢复**：所有中间状态在 SQLite，进程崩了可以接着跑。

## 工作流：九个阶段

| 阶段 | 做什么 | 出口条件 |
|---|---|---|
| `surface` | 导入流量、爬取、JS 分析，建攻击面 | 有攻击面且流量入库 |
| `cve` | 指纹匹配已知组件漏洞 | 技术节点有结论 |
| `recon` | 信息收集闭合，产出 recon-summary | 报告写出来 |
| `plan` | 生成结构化攻击计划 | 每个攻击点有对应测试类 |
| `domain` | 按计划执行测试，写台账 | 计划项有终态结果 |
| `completeness` | 对账：计划 vs 台账 | 缺口有在途复测任务 |
| `verification` | 独立重放确认 | 候选发现要么确认要么驳回 |
| `correlation` | 推导攻击链 | 链落库 |
| `report` | 生成报告 | 覆盖门禁通过 |

## 关键机制

### 1. 计划派生：一个参数，三种打法

```
/api/order?orderId=1001
  ├─ auth-agent       → idor    （换身份还能不能读）
  └─ injection-agent  → sqli, xss
```

计划不是"测 SQL 注入"这种粗粒度，而是 `节点 × 漏洞类 × 技术阶梯`。
派生规则是纯表驱动的，覆盖分母可枚举、可测试。

### 2. 台账与深度门禁：测没测透，机器说了算

- 每条 `record_ledger(node, class, technique, result, traffic_id)`；
- SQLi 的核心手法是 quote / boolean / waf-bypass / error / time；
- 声称测过却缺手法？完成时直接拒绝，要么补测，要么写 `inapplicable` 加理由。

### 3. 独立重放：自己说通不算通

命中后必须用**另一条**请求复现（不同会话/不同对象），且证据形态符合该类漏洞的契约
（越权要比对两个身份、上传要能回读），才允许 confirmed。

### 4. 覆盖矩阵：未测 ≠ 没有

报告门禁读的是覆盖矩阵：未闭合的计划项会阻止出报告，避免"没测"被写成"没问题"。

## 快速开始

要求 **Python 3.11+**。

```bash
git clone https://github.com/xiaoyuhenguai/rangers.git
cd rangers

python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -e ".[graph,desktop]"
```

配置模型（任意 OpenAI 兼容端点）：

```bash
cp rangers.example.toml rangers.toml
```

```toml
[llm]
default_provider = "deepseek"

[llm.providers.deepseek]
url = "https://api.deepseek.com"
api_key = "sk-..."
model = "deepseek-chat"
```

启动：

```bash
rangers ui              # 桌面窗口
rangers ui --browser    # 浏览器模式，默认 http://127.0.0.1:7950
```

首次进入 → 新建任务 → 填目标 → 导入一条流量（或粘贴请求）→ 开始执行。

## 配置

| 配置 | 说明 |
|---|---|
| `[llm.providers.*]` | 任意 OpenAI 兼容端点；`[llm.roles]` 可给不同角色分配不同模型 |
| `[proxy]` | `target` 打目标走的代理（接 Burp），`outbound` 检索/PoC 拉取 |
| `[ext]` | 可选外部工具：`nmap`、`dirsearch`、`ddddocr`（不配也能跑） |
| `[runtime]` | 并发、输出额度、上下文压缩阈值 |
| `scope_enforce` | 是否强制域名白名单（默认关，危险路径词表仍然生效） |

审批：主动扫描（目录/端口）需要 P3 审批：

```bash
rangers approvals grant <workspace> P3 --purpose "content discovery"
```

## 目录结构

```
rangers/
  agent_chat/     对话与工作流 Agent、工具面（35 个工具）
  agents/         角色执行器：surface / planner / domain / verification / report ...
  core/           状态库、计划、台账、门禁、范围校验、证据
  tools/          HTTP、爬虫、JS 分析、CVE、外部工具适配
  modules/        小程序 / 移动端 / 侦察 / 巡检等专项模块
  desktop/        FastAPI 后端 + Web 工作台
references/       方法论与判定标准（不含 payload）
tests/            117 个测试文件，1316 条用例
```

## 常见问题

**没有模型 key 能跑吗？**
CLI 的确定性能力（导入、爬取、指纹、JS 分析、报告）不依赖模型；Agent 编排需要模型。

**支持哪些模型？**
任何 OpenAI 兼容的 `chat/completions` 端点（DeepSeek、Qwen、GLM、Kimi、本地 vLLM 等）。
推理模型请注意把 `runtime.max_output_tokens` 调到 16384 以上。

**会不会把客户数据传出去？**
所有状态、流量、证据都在本地工作区（`projects/<host>/`）。只有你配置的模型厂商会看到提示词内容；
涉密场景可以把模型切到本地 vLLM。

**跑一半崩了怎么办？**
状态在 SQLite，重启后从当前阶段继续；`rangers status <workspace>` 看进度。

**能只用 CLI 吗？**
可以：`rangers init / crawl / js / cve / scan / report`，见 `rangers --help`。

## 安全与合规

**仅用于获得明确书面授权的目标。** 未授权测试可能违法。
项目默认带范围校验与危险路径审批，请保持开启。详见 [SECURITY.md](SECURITY.md)。

## Roadmap

- [ ] 多 Agent 并行执行（按角色并发，黑板协作）
- [ ] 覆盖矩阵可视化（节点 × 漏洞类）
- [ ] 报告模板自定义（等保 / 客户交付格式）
- [ ] 更多协议：GraphQL、WebSocket、gRPC

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。欢迎 issue / PR，尤其是判定逻辑与误报相关的反馈。

## 许可

[MIT](LICENSE)
