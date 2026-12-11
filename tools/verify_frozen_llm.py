"""在**打包后的环境里**验证模型调用链真的通 (TLS/证书/依赖在冻结环境下最容易坏)。

用法 (两种都行):

    # 1) 打包版: 把带 key 的配置临时放到包内, 再用 exe 的"解释器模式"跑本脚本
    copy rangers.toml dist\\Rangers\\rangers.toml
    dist\\Rangers\\Rangers.exe --run-script tools\\verify_frozen_llm.py
    copy /y nul dist\\Rangers\\rangers.toml            # 测完还原成不带 key 的

    # 2) 源码模式: .venv\\Scripts\\python.exe tools/verify_frozen_llm.py

检查: 配置能读 → provider 解析 → httpx/certifi TLS 正常 → 模型真回一句话。
只发一次极短请求 (max_tokens 很小), 不消耗配额。
"""
from __future__ import annotations

import sys


def main() -> int:
    from rangers.config import find_config_file, load_config

    path = find_config_file()
    print(f"配置文件: {path}")
    cfg = load_config()
    name = cfg.llm.default_provider
    provider = cfg.llm.providers.get(name)
    if provider is None:
        print(f"FAIL: 找不到 provider {name!r}")
        return 1
    print(f"provider: {name} model={provider.model} url={provider.url}")
    if not provider.api_key:
        print("SKIP: 当前配置没有 api_key (安装包默认不带 key) — 这一步需要在带 key 的配置下跑")
        return 2

    import certifi  # noqa: F401 - 冻结环境里证书包常常缺失
    import httpx

    print(f"httpx {httpx.__version__} · certifi {certifi.where()}")
    with httpx.Client(timeout=20, verify=certifi.where()) as client:
        resp = client.get(f"{provider.url.rstrip('/')}/models",
                          headers={"Authorization": f"Bearer {provider.api_key}"})
    print(f"GET {provider.url}/models -> {resp.status_code}")

    from langchain_openai import ChatOpenAI

    llm = ChatOpenAI(model=provider.model, api_key=provider.api_key,
                     base_url=provider.url, timeout=45, max_retries=1,
                     max_tokens=16)
    reply = llm.invoke("只回复一个字: 好")
    text = (reply.content or "").strip()
    print(f"模型回复: {text!r}")
    if not text:
        print("FAIL: 模型返回空内容")
        return 1
    print("结果: 打包环境的模型调用链正常")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
