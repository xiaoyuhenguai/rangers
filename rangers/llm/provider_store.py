"""全局模型厂商存储 (`$RANGERS_HOME/llm-providers.json`, 默认 ~/.rangers) + OpenAI 兼容 /models 发现。

桌面「设置 → 模型」里自定义厂商 (名称/baseURL/api_key), 解析可用模型后合并进
对话切换列表。内置 rangers.toml 厂商 (deepseek) 保持只读; 自定义厂商全局共享。

注: 这里存的是 API key, 属于**本机用户级状态**, 故意不放仓库内 (不会被拷给别人)。
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import httpx

from rangers.core.paths import rangers_home

STORE_DIR = rangers_home()
STORE_PATH = STORE_DIR / "llm-providers.json"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def _empty() -> dict:
    return {"providers": {}, "disabled_builtins": []}


def load_store() -> dict:
    try:
        data = json.loads(STORE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("providers"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return _empty()


def save_store(data: dict) -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STORE_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                          encoding="utf-8")


def list_custom() -> dict[str, dict]:
    return load_store()["providers"]


def disabled_builtins() -> list[str]:
    """被用户删掉的内置厂商 (墓碑): 内置也允许删除, 只是不销毁默认定义。"""
    rows = load_store().get("disabled_builtins") or []
    return [str(name) for name in rows if name]


def hide_builtin(name: str) -> bool:
    name = name.strip().lower()
    store = load_store()
    rows = [n for n in store.get("disabled_builtins") or []]
    if name in rows:
        return False
    rows.append(name)
    store["disabled_builtins"] = rows
    save_store(store)
    return True


def show_builtin(name: str) -> bool:
    name = name.strip().lower()
    store = load_store()
    rows = [n for n in store.get("disabled_builtins") or [] if n != name]
    if len(rows) == len(store.get("disabled_builtins") or []):
        return False
    store["disabled_builtins"] = rows
    save_store(store)
    return True


WIRE_APIS = ("auto", "chat", "responses")


def upsert(name: str, url: str, api_key: str, *, models: list[str] | None = None,
           wire_api: str | None = None, reasoning_effort: str | None = None,
           context_window: int | None = None) -> dict:
    name = name.strip().lower()
    if not NAME_RE.match(name):
        raise ValueError("厂商名须为字母开头的小写字母/数字/-/_ (≤32)")
    if not (url or "").strip().startswith(("http://", "https://")):
        raise ValueError("Base URL 必须以 http:// 或 https:// 开头")
    if not (api_key or "").strip():
        raise ValueError("api_key 不能为空")
    store = load_store()
    if name in (store.get("disabled_builtins") or []):
        # 重新添加同名厂商 → 清掉墓碑, 按自定义厂商处理
        store["disabled_builtins"] = [n for n in store["disabled_builtins"] if n != name]
    old = store["providers"].get(name) or {}
    wire = str(wire_api if wire_api is not None else old.get("wire_api") or "chat").lower()
    if wire not in WIRE_APIS:
        raise ValueError(f"未知接口类型: {wire} (可选 {'/'.join(WIRE_APIS)})")
    effort = str(reasoning_effort if reasoning_effort is not None
                 else old.get("reasoning_effort") or "").lower()
    store["providers"][name] = {
        "url": url.strip().rstrip("/"),
        "api_key": api_key.strip(),
        "models": [str(m) for m in (models or old.get("models") or [])][:200],
        "wire_api": wire,
        "reasoning_effort": effort,
        "context_window": int(context_window if context_window is not None
                              else old.get("context_window") or 0),
        "updated_at": time.time(),
    }
    save_store(store)
    # auto 协议: 后台探一次 /chat/completions 与 /responses, 把能用的写回(不阻塞保存)
    if wire == "auto" and store["providers"][name]["models"]:
        try:
            from rangers.config import LLMProvider
            from rangers.llm import probe

            rec = store["providers"][name]
            probe.schedule(LLMProvider(url=rec["url"], api_key=rec["api_key"],
                                       model=rec["models"][0]),
                           rec["models"][0], rec["api_key"])
        except Exception:
            pass
    return store["providers"][name]


def remove(name: str) -> bool:
    name = name.strip().lower()
    store = load_store()
    if name not in store["providers"]:
        return False
    del store["providers"][name]
    save_store(store)
    return True


def get_models(name: str) -> list[str]:
    rec = list_custom().get(name.strip().lower())
    return list(rec.get("models", [])) if rec else []


def discover(url: str, api_key: str, *, timeout: float = 15.0) -> list[str]:
    """GET {base}/v1/models 解析可用模型 (兼容 OpenAI 列表结构)。"""
    base = url.strip().rstrip("/")
    try:
        resp = httpx.get(base + "/models",
                         headers={"Authorization": f"Bearer {api_key.strip()}",
                                  "User-Agent": "rangers-desktop"},
                         timeout=timeout, verify=False)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        raise ValueError(f"拉取 /models 失败: {exc}") from exc
    models: list[str] = []
    if isinstance(data, dict):
        rows = data.get("data")
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict) and row.get("id"):
                    models.append(str(row["id"]))
        elif isinstance(data.get("models"), list):  # 部分网关风格
            models = [str(m) for m in data["models"]]
    elif isinstance(data, list):
        models = [str(m) for m in data]
    models = [m for m in dict.fromkeys(models) if m]
    if not models:
        raise ValueError("接口返回为空或无 id 字段 (确认它是 OpenAI 兼容 /v1/models)")
    return models


def augment_providers(cfg):
    """把全局自定义厂商并进 cfg.llm.providers (内置默认保留; 重复名跳过)。"""
    from rangers.config import LLMProvider
    extras = {}
    for name, rec in list_custom().items():
        if name in cfg.llm.providers:
            continue  # 与内置同名 → 不可覆盖, 提示用其他名字
        models = rec.get("models") or []
        extras[name] = LLMProvider(
            url=rec["url"], api_key=rec.get("api_key", ""),
            model=models[0] if models else "chat", weak_model=None,
            wire_api=rec.get("wire_api") or "chat",
            reasoning_effort=rec.get("reasoning_effort") or "",
            context_window=int(rec.get("context_window") or 0))
    hidden = set(disabled_builtins())
    providers = {**cfg.llm.providers, **extras}
    if hidden:
        providers = {n: p for n, p in providers.items() if n not in hidden}
    if not extras and not hidden:
        return cfg
    if dict(cfg.llm.providers) == providers:
        return cfg
    return cfg.model_copy(update={
        "llm": cfg.llm.model_copy(update={"providers": providers})})
