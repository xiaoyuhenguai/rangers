from __future__ import annotations

import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

CONFIG_FILENAME = "rangers.toml"

DEFAULT_DANGEROUS_PATH_REGEX = (
    r"(?i)(/logout|/signout|/delete|/remove|/reset|/payment|/transfer|/withdraw)"
)

# 强档角色走 provider.model (推理模型, 思维链可见); 其余角色默认 weak_model (快省)
STRONG_ROLES = {"planner", "verification", "freeattack", "chat"}

# 每角色单轮步数上限 (§7.1 #9)。**默认空 = 全部不限** —— 这是刻意保留的:
# 单轮内的长工具迭代是合法的 (见 tests/test_chat_agent.py::test_no_react_step_cap,
# 旧硬编码 REACT_STEPS=60 会误截断)。需要给分析型角色上紧箍时, 再按角色基名
# (去掉 `-agent` 后缀) 配置; 0 或缺省 = 不限, 未命中回退 "default"。
# 参考值 (取自 上游平台 STEP_CAPS, 非默认):
#   { chat = 0, pentest_auto = 40, injection = 20, auth = 20, file = 20,
#     business = 20, planner = 20, default = 20 }
DEFAULT_ROLES_STEPS: dict[str, int] = {}


def _default_providers() -> dict[str, LLMProvider]:
    return {
        "deepseek": LLMProvider(
            url="https://api.deepseek.com",
            api_key_env="DEEPSEEK_API_KEY",
            model="deepseek-v4-pro",
            weak_model="deepseek-flash",
        )
    }


class LLMProvider(BaseModel):
    model_config = ConfigDict(extra="ignore")

    url: str
    api_key: str = ""         # 直接写在 rangers.toml 里 (优先)
    api_key_env: str = ""     # 回退: 从该环境变量读 key
    model: str
    weak_model: str | None = None
    # 接口协议: chat=Chat Completions (/chat/completions); responses=OpenAI Responses API (/responses)。
    # 部分中转站/新版模型只开 responses —— 按 Codex 的 wire_api 说法对齐。
    wire_api: str = "chat"
    reasoning_effort: str = ""   # 仅 responses 生效: low / medium / high / xhigh
    # 该厂商/模型**真实**的上下文窗口 (token)。0=未知(用会话设置)。
    # 会话里可以选 1M, 但厂商只认 256K —— 不夹住的话压缩永远不触发, 每次都按上限计费。
    context_window: int = 0


class LLMConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    default_provider: str = "deepseek"
    providers: dict[str, LLMProvider] = Field(default_factory=_default_providers)
    roles: dict[str, str] = Field(default_factory=dict)

    def resolve(self, role: str) -> tuple[LLMProvider, str]:
        spec = self.roles.get(role)
        if spec and ":" in spec:
            name, _, model = spec.partition(":")
            provider = self.providers.get(name)
            if provider is not None:
                return provider, model
            # 这个角色指向的厂商被删掉了 → 回退到默认厂商, 不让整轮评估因为一行配置挂掉
        provider = self.providers.get(self.default_provider) or self._fallback_provider()
        if provider is None:
            raise ValueError(
                "没有可用的模型厂商 — 到 设置→模型 添加一个厂商, 或点【恢复内置厂商】")
        if role in STRONG_ROLES or not provider.weak_model:
            return provider, provider.model
        return provider, provider.weak_model

    def _fallback_provider(self) -> LLMProvider | None:
        """默认厂商被删后的兜底: 优先已配 key 的厂商, 否则取第一个 (字典顺序稳定)。"""
        if not self.providers:
            return None
        for provider in self.providers.values():
            if provider.api_key or (provider.api_key_env
                                    and os.environ.get(provider.api_key_env)):
                return provider
        return next(iter(self.providers.values()))

    def api_key(self, provider: LLMProvider) -> str | None:
        # 配置文件 api_key 优先;api_key_env 仅作回退
        if provider.api_key:
            return provider.api_key
        if provider.api_key_env:
            return os.environ.get(provider.api_key_env)
        return None


class ProxyConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    target: str | None = None
    outbound: str | None = None


class ExtConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    dirsearch: str | None = None
    nmap: str = "nmap"
    ddddocr: str = "python -m ddddocr"


class PathsConfig(BaseModel):
    """运行时目录落点。相对路径 = 相对项目根 (仓库内), 绝对路径 = 放别的盘。

    全部留空时用项目根默认: workspace / projects / data —— 这样把整个仓库拷给别人也能直接跑。
    """

    model_config = ConfigDict(extra="ignore")

    workspace: str = ""      # 空 → <项目根>/workspace (各评估工作区)
    projects: str = ""       # 空 → <项目根>/projects (桌面默认项目目录; 临时项目在其 .temp 下)
    data: str = ""           # 空 → <项目根>/data (指纹规则集 / CVE 缓存)


class SourceConfig(BaseModel):
    """一个外部信息源 (爱站/站长之家/风鸟): cookie 复用登录态, 只读查询。

    cookie 留空 → 该源视为未配置, 采集时跳过并如实记录 (不静默降级成"无数据")。
    也可用环境变量提供: `RANGERS_<NAME>_COOKIE` (如 RANGERS_AIZHAN_COOKIE)。
    """

    model_config = ConfigDict(extra="ignore")

    cookie: str = ""
    enabled: bool = True
    timeout: float = 20.0
    # 可选: 覆盖接口地址 (站点改版时不用改代码)
    base: str = ""


def _default_sources() -> dict[str, SourceConfig]:
    return {name: SourceConfig() for name in ("aizhan", "chinaz", "riskbird")}


class SourcesConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    aizhan: SourceConfig = Field(default_factory=SourceConfig)
    chinaz: SourceConfig = Field(default_factory=SourceConfig)
    riskbird: SourceConfig = Field(default_factory=SourceConfig)

    def get(self, name: str) -> SourceConfig | None:
        return getattr(self, name, None)


class RuntimeConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    max_agent_concurrency: int = 1
    max_model_calls: int = 1000
    max_model_tokens: int = 4_000_000
    max_output_tokens: int = Field(default=8192, ge=1)
    tool_output_keep: int = Field(default=6, ge=0, le=50)   # 最近 N 条工具输出保留全文, 更早的折叠
    # 上下文"收拾线"(tokens): 超过它就压缩, 与模型窗口无关。0=只按窗口 95% 判断。
    # 1M 窗口的模型如果只等 95%, 每次都会背 30-40 万 tokens —— 这条是省钱的主开关。
    compact_at_tokens: int = Field(default=300_000, ge=0)   # 成本上限(绝对)
    compact_at_ratio: float = Field(default=0.7, ge=0, le=1)  # 窗口比例(换模型自适应)
    # 是否在"非压缩步"也折叠旧输出: 默认关 —— 中途改写前缀会毁掉缓存命中(实测 54%)。
    fold_midhistory: bool = False
    budget_enabled: bool = False   # 默认关闭模型预算护栏(长任务不中断); True 才按上方限额预留
    budget_scope: str = Field(default="workspace", pattern="^(workspace|turn)$")
    max_background_jobs: int = Field(default=3, ge=1, le=16)
    approval_ttl_minutes: int = 30
    dangerous_path_regex: str = DEFAULT_DANGEROUS_PATH_REGEX
    # origin 白名单开关。False = 不再拦"域名不在 scope 内"(打后端/跨域靶场常需要);
    # 危险路径词表与 P2 审批仍然生效 —— 这是"关白名单", 不是"关掉全部护栏"。
    scope_enforce: bool = True
    verify_ssl: bool = False
    # 缓存层 (跨运行复用, 削减重复 LLM 调用与重复网络往返)
    llm_cache: bool = True                 # 相同 角色/模型/温度/提示词 的 LLM 响应直接复用
    llm_cache_ttl_seconds: int = Field(default=86400, ge=0)
    http_cache_ttl_seconds: int = Field(default=0, ge=0)   # 0=关闭; >0 时缓存幂等 GET/HEAD
    mcp_tool_cache_ttl_seconds: int = Field(default=60, ge=0)
    # 每角色单轮步数上限 (§7.1 #9); 键为角色基名 (去掉 -agent), 值 0 = 不限。
    # 默认空 = 全部不限 (保留"单轮长迭代合法"的既有设计); 按需按角色上紧箍。
    roles_steps: dict[str, int] = Field(default_factory=lambda: dict(DEFAULT_ROLES_STEPS))


def _default_browser_tools() -> dict[str, str]:
    # Playwright MCP 默认 profile;换其他 server 只改这里的工具名映射 (D11)
    return {
        "navigate": "navigate",
        "snapshot": "browser_snapshot",
        "click": "browser_click",
        "type": "browser_type",
        "network_requests": "browser_network_requests",
        "evaluate": "browser_evaluate",
    }


class BrowserMcpConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    enabled: bool = False
    command: str = ""          # stdio server, e.g. "npx @playwright/mcp@latest"
    url: str = ""              # 或 HTTP/SSE server, e.g. http://127.0.0.1:8931/mcp
    tools: dict[str, str] = Field(default_factory=_default_browser_tools)


class McpServerConfig(BaseModel):
    """外部 MCP server (联邦): 多 server 工具聚合, 工具名带 `<server>::` 命名空间。

    command (stdio) 与 url (HTTP/SSE) 二选一; 熔断与并发上限防止单个 server 拖垮全局。
    """
    model_config = ConfigDict(extra="ignore")

    name: str = ""
    enabled: bool = True
    command: str = ""
    url: str = ""
    bearer_token_env: str = ""
    bearer_token_file: str = ""
    allow_tools: list[str] = Field(default_factory=list)
    deny_tools: list[str] = Field(default_factory=list)
    timeout: float = 60.0
    max_concurrency: int = Field(default=4, ge=1, le=64)
    failure_threshold: int = Field(default=3, ge=1)   # 连续失败达到即熔断
    cooldown_seconds: float = 30.0                    # 熔断后冷却多久再试


class RangersConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    llm: LLMConfig = Field(default_factory=LLMConfig)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    ext: ExtConfig = Field(default_factory=ExtConfig)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
    browser_mcp: BrowserMcpConfig = Field(default_factory=BrowserMcpConfig)
    mcp_servers: list[McpServerConfig] = Field(default_factory=list)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    sources: SourcesConfig = Field(default_factory=SourcesConfig)

    def source_cookie(self, name: str) -> str:
        """外部信息源 cookie: 配置文件优先, 回退环境变量 RANGERS_<NAME>_COOKIE。"""
        src = self.sources.get(name)
        if src and src.cookie.strip():
            return src.cookie.strip()
        return os.environ.get(f"RANGERS_{name.upper()}_COOKIE", "").strip()


def resolve_step_cap(cfg: "RangersConfig", role: str) -> int:
    """角色单轮步数上限 (0 = 不限)。role 去掉 `-agent` 后缀后查表, 未命中回退 default。"""
    table = cfg.runtime.roles_steps or {}
    base = (role or "").removesuffix("-agent") or "chat"
    if base in table:
        return int(table[base] or 0)
    return int(table.get("default", 0) or 0)


DEFAULT_CONFIG_TEXT = """\
# Rangers 配置 — 查找顺序: ./rangers.toml > ~/.rangers/config.toml > 内置默认

[llm]
default_provider = "deepseek"

[llm.providers.deepseek]
url = "https://api.deepseek.com"
api_key = "sk-在这里填你的key"          # 直接写配置文件 (推荐,查找顺序: ./rangers.toml > ~/.rangers/config.toml)
# api_key_env = "DEEPSEEK_API_KEY"     # 回退方式: 从环境变量读 (api_key 未填时才生效)
model = "deepseek-v4-pro"            # 强档: chat/planner/verification/freeattack (V4 Pro 正式版, 思维链可见)
weak_model = "deepseek-flash"         # 中档: domain/意图分类 (新版 Flash, 秒回)

# 角色分配用 "provider:model" 记法,未列出的角色走 default_provider 的分档逻辑
[llm.roles]
planner = "deepseek:deepseek-v4-pro"
verification = "deepseek:deepseek-v4-pro"
freeattack = "deepseek:deepseek-v4-pro"

# 换中转站/厂家示例: 换 url + api_key 即可,任意 OpenAI 兼容端点
# [llm.providers.relay]
# url = "https://你的中转站/v1"
# api_key = "sk-xxx"
# model = "gpt-4o"
# weak_model = "gpt-4o-mini"

# 涉密评估可整体切本地: 把 default_provider 改成下述 vllm 并取消注释
# [llm.providers.vllm]
# url = "http://127.0.0.1:8000/v1"
# model = "qwen2.5:32b"
# weak_model = "qwen2.5:14b"

[proxy]
# target = "http://127.0.0.1:8080"    # 作用于打目标(观测镜挂这里,如 Burp)
# outbound = "http://127.0.0.1:7890"  # 作用于联网检索/PoC 拉取

[ext]
# dirsearch = "python tools/dirsearch/dirsearch.py"
nmap = "nmap"
ddddocr = "python -m ddddocr"

# 运行时目录落点: 相对路径 = 相对项目根(仓库内, 拷给别人也能跑); 绝对路径 = 放别的盘
# 三项都留空时用项目根默认值 workspace / projects / data
[paths]
# workspace = "workspace"     # 各评估工作区 (rangers init 的落点)
# projects  = "projects"      # 桌面默认项目目录 (临时项目在其 .temp 下)
# data      = "data"          # 指纹规则集 / CVE 缓存

# 浏览器 MCP 可选适配器 (JS 渲染/登录态站点补充采集)
# [browser_mcp]
# enabled = true
# command = "npx @playwright/mcp@latest"    # stdio server
# url = "http://127.0.0.1:8931/mcp"         # 或 HTTP/SSE server (二选一)
# 换其他浏览器 server 只改工具名映射:
# [browser_mcp.tools]
# navigate = "navigate"
# snapshot = "browser_snapshot"
# click = "browser_click"
# type = "browser_type"
# network_requests = "browser_network_requests"

[runtime]
max_agent_concurrency = 3
max_output_tokens = 8192
budget_scope = "workspace"       # workspace 累计; turn 每次用户请求单独计限额
approval_ttl_minutes = 30
verify_ssl = false
# dangerous_path_regex 会覆盖默认的危险路径名单(logout/delete/reset/payment/...)
# dangerous_path_regex = "(?i)(/logout|/danger)"

# 缓存层 (跨运行复用, 削减重复 LLM 调用与重复网络往返; 缓存库 <workspace>/rangers-cache.sqlite)
llm_cache = true                 # 相同 角色/模型/温度/提示词 的响应直接复用 (省 token 与延迟)
llm_cache_ttl_seconds = 86400
http_cache_ttl_seconds = 0       # 0=关闭; 设 >0 时缓存幂等 GET/HEAD (如 120)
mcp_tool_cache_ttl_seconds = 60  # 外部 MCP 工具清单缓存

# 每角色单轮步数上限 (§7.1 #9): 键=角色基名(去掉 -agent), 值=上限(0=不限)
# 默认空 = 全部不限 —— 单轮长迭代是合法的 (tests/test_chat_agent.py::test_no_react_step_cap);
# 需要给分析型角色上紧箍时再按角色配置, 参考值:
# roles_steps = { chat = 0, pentest_auto = 40, injection = 20, auth = 20, file = 20, business = 20, default = 20 }

# 外部 MCP 联邦: 多个 server 的工具聚合成一个工具集, 工具名带 <server>:: 命名空间
# [[mcp_servers]]
# name = "chrome"
# command = "npx @playwright/mcp@latest"   # stdio server (与 url 二选一)
# # url = "http://127.0.0.1:8931/mcp"      # 或 HTTP/SSE server
# max_concurrency = 4
# failure_threshold = 3                    # 连续失败即熔断, 冷却后自动重试
# cooldown_seconds = 30
"""


def _package_root() -> Path:
    # 统一走 core.paths.project_root() (本文件上两级 = 仓库根, editable 安装时即检出目录)
    from rangers.core.paths import project_root

    return project_root()


def find_config_file(explicit: Path | None = None) -> Path | None:
    """按查找顺序返回第一个存在的配置文件。

    explicit > (打包运行: exe 旁 rangers.toml) > ./rangers.toml (CWD) > 包根 rangers.toml
    > ~/.rangers/config.toml。
    包根回退保证从任意目录启动 (桌面快捷方式/别的终端 CWD) 都能找到项目配置,
    不会静默降级到无 key 的内置默认; 打包运行则把 exe 旁的配置排在 CWD 前面 ——
    安装目录里的才是"这个包自己的配置", 免得从别处启动就捡到不相干的 rangers.toml。
    """
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    from rangers.core.frozen import is_frozen

    if is_frozen():
        candidates.append(_package_root() / CONFIG_FILENAME)
    candidates.append(Path.cwd() / CONFIG_FILENAME)
    candidates.append(_package_root() / CONFIG_FILENAME)
    candidates.append(Path.home() / ".rangers" / "config.toml")
    for path in candidates:
        if path.is_file():
            return path
    return None


def load_config(explicit: Path | None = None) -> RangersConfig:
    path = find_config_file(explicit)
    if path is None:
        return RangersConfig()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    return RangersConfig.model_validate(data)
