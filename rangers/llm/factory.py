from __future__ import annotations

from rangers.config import RangersConfig


def llm_available(cfg: RangersConfig, role: str = "planner") -> bool:
    try:
        provider, _model = cfg.llm.resolve(role)
    except ValueError:
        return False
    return cfg.llm.api_key(provider) is not None


def _missing_key(provider, name: str = "") -> ValueError:
    hint = f"[llm.providers.{name}]" if name else "[llm.providers.*]"
    # 不用 "EMPTY" 占位 — 那会以 401 "Authentication Fails" 暴露给用户, 无法定位
    return ValueError(
        f"api_key 未配置 (provider url: {provider.url}) — 在 rangers.toml 的 "
        f"{hint} 里填 api_key 后重试; 修改后已运行的应用自动热生效"
    )


def build_model(provider, model: str, *, api_key: str | None = None,
                temperature: float = 0.1):
    """按 provider.wire_api 构建模型。

    chat (默认): Chat Completions (/chat/completions), 带 deepseek 思维链解析;
    responses:   OpenAI Responses API (/responses) —— 部分中转站/新版模型只开它,
                 用 chat/completions 打过去就是 404。对齐 Codex 的 wire_api 说法。
    """
    api_key = api_key or provider.api_key or None
    wire = (getattr(provider, "wire_api", "") or "chat").strip().lower()
    if wire == "auto":
        # 没配置协议时自动选: 已有结论直接用, 否则先按 chat 走 + 后台探测并写回
        # (推理模型一次探针要 10s+, 不能挡在发消息路径上)
        from rangers.llm.probe import cached_wire_api, schedule
        wire = cached_wire_api(provider, model) or "chat"
        schedule(provider, model, api_key or "")
    if wire == "responses":
        from rangers.llm.responses import ChatResponses

        kwargs = {}
        effort = (getattr(provider, "reasoning_effort", "") or "").strip().lower()
        if effort:
            # 推理型模型不接受自定义 temperature; 用 reasoning.effort 表达强度
            kwargs["reasoning_effort"] = effort
        else:
            kwargs["temperature"] = temperature
        return ChatResponses(
            model=model,
            base_url=provider.url,
            api_key=api_key,
            max_retries=1,
            use_responses_api=True,
            **kwargs,
        )
    from rangers.llm.deepseek import ChatDeepSeek

    return ChatDeepSeek(
        model=model,
        base_url=provider.url,
        api_key=api_key,
        temperature=temperature,
        max_retries=1,
    )


def get_model(cfg: RangersConfig, role: str):
    """Build a chat model for a role. Raises if the provider or key is missing."""
    provider, model = cfg.llm.resolve(role)
    key = cfg.llm.api_key(provider)
    if not key:
        raise _missing_key(provider)
    return build_model(provider, model, api_key=key, temperature=0.1)


def get_fast_model(cfg: RangersConfig, role: str = "chat"):
    """快模型 (意图分类/路由用): 优先 provider.weak_model — 非推理模型秒回,
    不会像 deepseek-reasoner 那样先"思考"十几秒才输出 chat/test。"""
    provider, model = cfg.llm.resolve(role)
    key = cfg.llm.api_key(provider)
    if not key:
        raise _missing_key(provider)
    return build_model(provider, provider.weak_model or model, api_key=key, temperature=0)


def get_fast_model_by_spec(cfg: RangersConfig, spec: str, *, reasoning_effort: str | None = None):
    """与 get_model_by_spec 同一 provider 的快模型 (意图分类/路由用)。

    为什么需要它: 会话里把对话模型切到自定义厂商后, 分类器若仍按 `[llm.roles] chat`
    解析, 会悄悄打回默认厂商 —— 用户以为在用 A 家, 实际分类请求花的是 B 家的余额
    (B 家欠费就 402, 看着像"明明 A 有钱")。分类必须跟随当前模型所属 provider。
    """
    name, _, model = spec.partition(":")
    provider = cfg.llm.providers.get(name)
    if provider is None:
        raise ValueError(f"未知 provider: {name}")
    key = cfg.llm.api_key(provider)
    if not key:
        raise _missing_key(provider, name)
    if reasoning_effort is not None:
        provider = provider.model_copy(update={"reasoning_effort": reasoning_effort})
    return build_model(provider, provider.weak_model or model or provider.model,
                       api_key=key, temperature=0)


def get_model_by_spec(cfg: RangersConfig, spec: str, *, reasoning_effort: str | None = None):
    """按 "provider:model" spec 构建 (chat 会话运行时切模型); 缺模型名用 provider 默认。

    reasoning_effort 是会话级覆盖 (UI 里可调); 不传则用厂商配置。
    """
    name, _, model = spec.partition(":")
    provider = cfg.llm.providers.get(name)
    if provider is None:
        raise ValueError(f"未知 provider: {name} (rangers.toml [llm.providers] 里没有)")
    key = cfg.llm.api_key(provider)
    if not key:
        raise _missing_key(provider, name)
    if reasoning_effort is not None:
        provider = provider.model_copy(update={"reasoning_effort": reasoning_effort})
    return build_model(provider, model or provider.model, api_key=key, temperature=0.1)


def default_chat_spec(cfg: RangersConfig) -> str:
    """chat 角色当前生效的 "provider:model" spec (模型切换器的默认选中项)。"""
    provider, model = cfg.llm.resolve("chat")
    name = next((n for n, p in cfg.llm.providers.items() if p is provider),
                cfg.llm.default_provider)
    return f"{name}:{model}"


def list_model_options(cfg: RangersConfig) -> list[dict]:
    """模型切换器的可选清单: 配置 provider 的主/弱模型 + 全局自定义厂商发现的全部模型。"""
    options: list[dict] = []
    seen: set[str] = set()
    for name, p in cfg.llm.providers.items():
        for m in dict.fromkeys([p.model] + ([p.weak_model] if p.weak_model else [])):
            spec = f"{name}:{m}"
            if spec in seen:
                continue
            seen.add(spec)
            options.append({
                "spec": spec,
                "label": _model_label(m),
                "provider": name,
                "available": cfg.llm.api_key(p) is not None,
            })
    # 全局自定义厂商: 发现的模型全部可切
    from rangers.llm.provider_store import list_custom
    for name, rec in list_custom().items():
        p = cfg.llm.providers.get(name)
        for mid in rec.get("models", []):
            spec = f"{name}:{mid}"
            if spec in seen or not mid:
                continue
            seen.add(spec)
            options.append({
                "spec": spec,
                "label": _model_label(mid),
                "provider": name,
                "available": p is not None and cfg.llm.api_key(p) is not None,
            })
    return options


_BRAND_CAPS = {
    "deepseek": "DeepSeek", "glm": "GLM", "qwen": "Qwen", "gpt": "GPT",
    "kimi": "Kimi", "moonshot": "Moonshot", "claude": "Claude",
    "gemini": "Gemini", "doubao": "Doubao", "minimax": "MiniMax",
    "ernie": "ERNIE", "spark": "Spark", "yi": "Yi", "baichuan": "Baichuan",
    "llama": "LLaMA", "mistral": "Mistral", "api": "API", "llm": "LLM",
}


def _model_label(model: str) -> str:
    """deepseek-reasoner → DeepSeek Reasoner; v4-pro-flash → V4 Pro Flash。"""
    words = [w for w in model.replace("_", "-").split("-") if w]
    return " ".join(_BRAND_CAPS.get(w.lower(), w.capitalize()) for w in words)
