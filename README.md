# Rangers

<p>
  <img alt="license" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="python" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="tests" src="https://img.shields.io/badge/tests-1316%20passed-brightgreen">
  <img alt="tools" src="https://img.shields.io/badge/agent%20tools-63-orange">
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

- [为什么不一样](#为什么不一样)
- [核心能力](#核心能力)
- [界面](#界面)
- [一次测试长什么样](#一次测试长什么样)
- [架构](#架构)
- [关键机制](#关键机制)
  - [攻击面建模](#攻击面建模)
  - [计划派生](#计划派生)
  - [技术阶梯与深度门禁](#技术阶梯与深度门禁)
  - [证据纪律与验证契约](#证据纪律与验证契约)
  - [独立复现](#独立复现)
  - [覆盖与完整性对账](#覆盖与完整性对账)
  - [攻击链关联](#攻击链关联)
  - [带外检测 OAST](#带外检测-oast)
  - [被动扫描](#被动扫描)
  - [知识体系](#知识体系)
  - [人机协同](#人机协同)
  - [工程与成本](#工程与成本)
- [信息收集与资产测绘](#信息收集与资产测绘)
- [小程序与移动端](#小程序与移动端)
- [快速开始](#快速开始)
- [配置](#配置)
- [扩展](#扩展)
- [目录结构](#目录结构)
- [常见问题](#常见问题)
- [安全与合规](#安全与合规)
- [Roadmap](#roadmap)
- [许可](#许可)

## 为什么不一样

| 常见自动化工具 | Rangers |
|---|---|
| 扫到回显就报"存在注入" | 先取基线，再做差分；命中后换一条新请求独立复现 |
| "未发现漏洞"其实是"没测" | 覆盖矩阵 + 报告门禁：未闭合的计划项不允许出报告 |
| 模型说测过就算测过 | 每个「攻击点 × 漏洞类 × 技术」必须落台账，缺技术直接拒绝完成 |
| 黑盒一把梭，不可复现 | 状态全落 SQLite，进程崩了可以接着跑；同一条流量可回放 |
| 结果是一堆 URL | 结果是「攻击面图 + 计划 + 台账 + 证据 + 报告」五件套 |
| 知识写死在代码里 | 检测规格 / 知识包 / playbook / 经验库都可热加载 |

一句话：**它不是更快的扫描器，是把渗透过程变成可验收的工程**。

## 核心能力

| 模块 | 能力 |
|---|---|
| 信息收集 | 被动子域、指纹识别（Wappalyzer + FingerprintHub）、JS 资产抓取与端点提取、流量导入（HAR / Raw / Burp XML / 浏览器）、小程序解包 |
| 攻击面建模 | 路由、参数（query / body / cookie / header / path）、文件、技术组件；静态资源自动排除，避免污染覆盖分母 |
| 攻击计划 | 按「攻击面维度 × 维度取值」派生测试项：id 类参数自动拆成越权 / 注入 / XSS，非 GET 自动加业务逻辑 |
| 测试执行 | 注入（SQLi / XSS / SSTI / 命令注入 / XXE / 路径穿越）、鉴权与越权（IDOR / 角色 / 多租户）、文件（上传 / 下载 / 包含）、业务逻辑、组件 CVE、自由攻击 |
| 证据体系 | 每个请求落 `traffic` + `evidence`（请求/响应/耗时），台账绑定 `traffic_id`，会话区分身份 |
| 验证 | 独立重放（candidate → reproduced → confirmed）、按漏洞类型的结构化校验契约 |
| 收尾 | 完整性对账、覆盖矩阵、注入深度门禁、攻击链关联、报告导出（含请求/响应与复现步骤） |
| 工作台 | 任务看板、对话指挥、攻击面图、流量回放、漏洞详情、报告、运行记录、Windows 安装包 |

**规模**：约 4.4 万行 Python、63 个 Agent 工具、14 个角色执行器、117 个测试文件 / 1316 条用例。

## 界面

**漏洞详情**：请求头 / 请求体 / 响应头 / 响应体，全部是数据库里存的原始流量，不是重新构造的。

![漏洞详情](docs/images/finding-detail.png)

## 一次测试长什么样

1. **建任务**：填目标，粘贴一条登录后的请求（或导入 HAR / Burp）。
2. **信息收集**：被动子域 + 指纹 + JS 接口 + 流量导入，产出资产与路由。
3. **攻击面**：每个参数成为节点，标注位置（query/body/path/header/cookie）与所属路由。
4. **出计划**：`/api/order?orderId=1001` 自动拆成「越权（idor）」+「注入（sqli/xss）」三条待办，每条带技术清单。
5. **按计划打**：Agent 逐项构造请求，批量探针 + 逐条台账；阴性也记，写明用了什么手法。
6. **对账**：完整性代理比对「计划 vs 台账」，发现缺口就生成复测任务（按角色合并，不是一项一个任务）。
7. **独立验证**：命中项换身份/换对象重新复现，按契约提交证据，机器判定 confirmed。
8. **关联**：把"信息泄露 + 弱口令"这类组合串成攻击链，给出影响面。
9. **出报告**：覆盖门禁通过后导出，报告里带请求、响应、复现步骤。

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
                                    │ 63 个工具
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
- **模型只做判断**：打哪个点、构造什么 payload、结果算不算；
- **状态可恢复**：所有中间状态在 SQLite，进程崩了可以接着跑；
- **人机边界清晰**：主动扫描要审批，越界请求直接拒绝。

## 关键机制

### 攻击面建模

一个节点 = 一个可测试的「入口」。

| 维度 | 例子 | 派生 |
|---|---|---|
| `route` | `GET /api/v1/orders` | 认证 / 未授权访问 / CORS |
| `parameter` | `orderId`（query） | 越权 / 注入 / XSS |
| `file` | `/download?file=report.pdf` | 路径穿越 / 任意文件读取 |
| `tech` | `Spring Boot 3.2` | 组件 CVE |
| `host` | `admin.example.com` | 子域接管 / 默认口令 |

静态资源（`.js/.css/.png`）、健康检查、埋点噪声会被剔除——**覆盖分母干净，进度才有意义**。

### 计划派生

计划不是"测 SQL 注入"这种粗粒度，而是 `节点 × 漏洞类 × 技术阶梯`。派生规则表驱动：

```
param(...orderId, in=query)   → idor, sqli, xss
param(...keyword, in=query)   → sqli, xss, business-logic
route(GET  /api/...)          → auth, idor
route(POST /api/...)          → business-logic
file(...file, in=query)       → path-traversal, lfi
tech(Spring Boot)             → cve-lookup
```

规则可测、可枚举；新增一类参数只改一张表，不用改 Agent 提示词。

### 技术阶梯与深度门禁

每个漏洞类有一组"必须覆盖的手法"：

| 漏洞类 | 核心手法 |
|---|---|
| `sqli` | quote / boolean / error / time / waf-bypass |
| `xss` | reflected / dom / filter-bypass |
| `idor` | object-access / tenant-isolation |
| `upload` | type-bypass / content-check / path-traversal |
| `ssrf` | internal-access / protocol-smuggle / metadata |
| `lfi` | traversal / wrapper / log-poison |

声称测过、但缺手法？完成时直接拒绝：要么补测，要么 `applicability_declare` 写明为什么测不了（要带证据引用）。

### 证据纪律与验证契约

不同漏洞要的证据形态不一样，提交验证时按契约校验：

| 漏洞类 | 契约 | 最少证据 |
|---|---|---|
| 越权 | `object-access` | 两个不同身份的会话，读同一个对象 |
| 多租户 | `tenant-isolation` | 同一身份，只改租户/组织参数读到别家数据 |
| 上传 | `type-bypass` | 绕过前后的响应对比 + 回读成功标记 |
| 角色 | `role-manipulation` | 自赋权请求 + 回读角色列表 |
| 注入 | 回显/时间/报错 | 基线 vs 探针，显式忽略动态字段 |

没有 `traffic_id` 的"发现"不会被接受；`positive` 必须能指到真实请求。

### 独立复现

`candidate → reproduced → confirmed` 三步走：

- **不是同一个请求重放两次**：换身份、换对象、换会话；
- **判定与执行分离**：验证由独立评估器（`evaluator`）记录，避免"自己宣布自己通过"；
- **失败要能解释**：驳回也要写理由，避免"漏报变误报"。

### 覆盖与完整性对账

- 覆盖矩阵按「节点 × 漏洞类」统计状态（untested / tested / blocked / inapplicable）；
- 完整性代理定期比对「计划 vs 台账」，把缺口变回复测任务；
- 复测任务按角色合并（一场测评 150 个缺口 → 十几条任务），避免"一项一任务"的流程空转；
- 报告门禁读覆盖矩阵：有未闭合项就不给出报告。

### 攻击链关联

单点中危常常不是终点。内置组合规则：

- `SSRF → RCE`：SSRF 打内网服务，升级为命令执行；
- `LFI → RCE`：文件包含读日志/配置，投毒升级；
- `信息泄露 → 凭据滥用`：源码/配置泄露拿到密钥，横向到其它系统；
- `导出接口 IDOR → 批量数据`：单条越权放大为全量导出。

只有两个环节都被 confirmed 才算链成立，避免"想象链"。

### 带外检测 OAST

盲注、SSRF、XXE 这类"没有回显"的漏洞靠带外确认：

- 本地起回调服务，生成唯一子域/路径；
- payload 带出站地址，回调命中即证明可达；
- 回调记录与 `traffic_id` 关联，进证据链。

不依赖第三方平台，内网/离线环境也能用。

### 被动扫描

不额外发请求，只分析**已有流量**：

- 从历史响应里找密钥、内网地址、报错栈、目录列表；
- 规则可用 TOML 扩展（参考 `references/passive/`）；
- 结果按 `traffic_id` 聚合，直接进入发现候选。

对"只给流量、不让扫"的场景尤其有用。

### 知识体系

四层，互不耦合：

| 层 | 作用 | 位置 |
|---|---|---|
| 检测规格 | 定义漏洞类、角色、技术阶梯 | `references/detections/*.toml` |
| 方法论 | 怎么测、判定标准、证据要求 | `references/methodology/` |
| playbook | 特定场景的步骤清单 | `~/.rangers/` 或界面导入 |
| 经验库 | 跨项目的"踩坑结论"，按目标指纹命中 | 本地 SQLite |

**仓库只带方法论，不带 payload**——具体利用知识由使用者自己装，避免把工具变成"开箱即用的攻击包"。

### 人机协同

- **审批**：主动扫描（目录/端口）需 P3 授权；危险路径（logout/delete/reset）单独审批；
- **豁免**：确实测不了的项，走 `waiver_request`，由人决定，不进报告；
- **mission / focus**：人可以随时给方向（"先看支付"），Agent 在当前计划内调整优先级；
- **协作**：任务可分派给子会话，父子共享黑board（事实、资产、发现）。

### 工程与成本

- **状态**：SQLite WAL，单文件随工作区走；崩了 `rangers status` 看断点，接着跑；
- **上下文**：只把摘要回灌，完整响应落证据；超阈值自动压缩；
- **缓存**：稳定前缀 + 尾部易变块分离，命中厂商 prompt cache；
- **并发**：批量探针并发 6，单批最多 20 条；批量台账 / 批量收口；
- **预算**：按轮/按任务限制调用数与 token，超了停而不是烧；
- **可观测**：每次模型调用、工具执行、证据写入都有事件流，界面可回看。

## 信息收集与资产测绘

信息收集不是"丢给子域工具跑一遍"，而是把结果**沉淀成可测试的资产**：

- **被动子域**：证书透明度、DNS 聚合、第三方数据源，去重后进资产表；
- **指纹**：Wappalyzer + FingerprintHub，识别 server / framework / 语言 / 中间件，直接关联 CVE；
- **JS 资产**：抓 bundle、提取接口（含 `"/api/x/"+id+"/y"` 拼接路径、baseURL 还原），产出可测试的路由；
- **流量导入**：HAR / Raw / Burp XML / 浏览器抓包，导入即建模（路由 + 参数 + 文件）；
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

### 不想装环境？

到 [Releases](https://github.com/xiaoyuhenguai/rangers/releases) 下载 Windows 免安装包
（自带 Python 运行时与 Chromium，解压双击 `Rangers.exe`）。
安装包由 GitHub Actions 在打 tag 时自动构建，不需要本地打包。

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

## 构建安装包

本地想自己打一个也可以（需要 PyInstaller，脚本会自动装）：

```bash
python tools/pack/build_win.py --zip
# 产物: dist/Rangers/（免安装目录）与 dist/Rangers-*.zip
```

打 tag 会触发 `.github/workflows/release.yml` 自动构建并上传到 Releases：

```bash
git tag v0.1.0 && git push origin v0.1.0
```

## 扩展

| 想扩展 | 怎么做 |
|---|---|
| 新漏洞类 / 新技术 | 在 `references/detections/*.toml` 加规格，计划与门禁自动识别 |
| 新方法论 | 放 `~/.rangers/knowledge/<pack>/`，界面上挂给某个角色 |
| 新工具 | 写 Python 函数加 `@tool`，或用 `run_script` 现写现跑（批量模式只回摘要） |
| 接 MCP | 支持 stdio / HTTP MCP server，工具自动并入工具面 |
| 新报告格式 | 自定义 `report_export` 模板（客户交付 / 等保 / 内部归档） |

## 目录结构

```
rangers/
  agent_chat/     对话与工作流 Agent、工具面（63 个工具）
  agents/         角色执行器：surface / planner / domain / verification / report ...
  core/           状态库、计划、台账、门禁、范围校验、证据、事实黑板
  tools/          HTTP、爬虫、JS 分析、CVE、OAST、被动扫描、外部工具适配
  modules/        小程序 / 移动端 / 侦察 / 巡检等专项模块
  desktop/        FastAPI 后端 + Web 工作台
references/       检测规格、方法论、判定标准（不含 payload）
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

**为什么报告里有些项被标成 blocked？**
说明那一项确实无法判定（需要登录态、环境依赖、目标不可达）。这是如实记录，不是缺陷。

## 安全与合规

**仅用于获得明确书面授权的目标。** 未授权测试可能违法。
项目默认带范围校验与危险路径审批，请保持开启。详见 [SECURITY.md](SECURITY.md)。

## Roadmap

- [ ] 多 Agent 并行执行（按角色并发，黑板协作）
- [ ] 覆盖矩阵可视化（节点 × 漏洞类热力图）
- [ ] 报告模板自定义（等保 / 客户交付格式）
- [ ] 更多协议：GraphQL、WebSocket、gRPC
- [ ] 浏览器端的录制回放（点一遍生成测试用例）

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。欢迎 issue / PR，尤其是判定逻辑与误报相关的反馈。

## 许可

[MIT](LICENSE)
