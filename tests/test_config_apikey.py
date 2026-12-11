"""apikey 读取: 配置文件 api_key 优先,api_key_env 仅回退。"""
from rangers.config import LLMConfig, LLMProvider, RangersConfig, load_config
from rangers.llm.factory import llm_available


def _cfg(api_key: str = "", api_key_env: str = "") -> RangersConfig:
    llm = LLMConfig(providers={
        "deepseek": LLMProvider(
            url="https://api.deepseek.com", api_key=api_key,
            api_key_env=api_key_env, model="deepseek-reasoner",
            weak_model="deepseek-chat",
        )
    })
    return RangersConfig(llm=llm)


def test_api_key_from_config_file(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    cfg = _cfg(api_key="sk-from-file")
    provider = cfg.llm.providers["deepseek"]
    assert cfg.llm.api_key(provider) == "sk-from-file"
    assert llm_available(cfg) is True


def test_config_file_takes_priority_over_env(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-from-env")
    cfg = _cfg(api_key="sk-from-file", api_key_env="DEEPSEEK_API_KEY")
    provider = cfg.llm.providers["deepseek"]
    assert cfg.llm.api_key(provider) == "sk-from-file"


def test_env_fallback_only_when_file_key_empty(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-from-env")
    cfg = _cfg(api_key_env="DEEPSEEK_API_KEY")
    provider = cfg.llm.providers["deepseek"]
    assert cfg.llm.api_key(provider) == "sk-from-env"


def test_no_key_anywhere(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    cfg = _cfg(api_key_env="DEEPSEEK_API_KEY")
    provider = cfg.llm.providers["deepseek"]
    assert cfg.llm.api_key(provider) is None
    assert llm_available(cfg) is False


def test_load_config_reads_toml_api_key(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    (tmp_path / "rangers.toml").write_text(
        '[llm]\n'
        'default_provider = "deepseek"\n'
        '\n[llm.providers.deepseek]\n'
        'url = "https://api.deepseek.com"\n'
        'api_key = "sk-toml-key"\n'
        'model = "deepseek-reasoner"\n'
        'weak_model = "deepseek-chat"\n',
        encoding="utf-8",
    )
    cfg = load_config()
    provider = cfg.llm.providers["deepseek"]
    assert cfg.llm.api_key(provider) == "sk-toml-key"
    assert llm_available(cfg) is True


def test_default_template_toml_is_valid(tmp_path):
    """rangers config init 生成的模板必须能被 load_config 解析。"""
    import tomllib

    from rangers.config import DEFAULT_CONFIG_TEXT

    data = tomllib.loads(DEFAULT_CONFIG_TEXT)
    assert "llm" in data
    provider = data["llm"]["providers"]["deepseek"]
    assert "api_key" in provider
    assert provider["api_key"].startswith("sk-")
    LLMConfig.model_validate(data["llm"])


# ---- 配置查找回退: 任意 CWD 启动都能找到项目配置 (修复 "EMPTY key" 401) ----

def test_find_config_file_falls_back_to_package_root(tmp_path, monkeypatch):
    """CWD 没有 rangers.toml 时回退包根 — 桌面快捷方式/别的目录启动不再静默丢 key。"""
    import rangers.config as cfg_mod
    from rangers.config import find_config_file

    pkg_root = tmp_path / "proj"
    pkg_root.mkdir()
    (pkg_root / "rangers.toml").write_text(
        '[llm]\n[llm.providers.deepseek]\nurl = "https://api.deepseek.com"\n'
        'api_key = "sk-pkg-root"\nmodel = "deepseek-reasoner"\n', encoding="utf-8")
    monkeypatch.setattr(cfg_mod, "_package_root", lambda: pkg_root)

    other = tmp_path / "elsewhere"
    other.mkdir()
    monkeypatch.chdir(other)

    p = find_config_file()
    assert p == pkg_root / "rangers.toml"  # CWD 没有 → 包根兜底

    # CWD 有配置时仍然优先
    (other / "rangers.toml").write_text(
        '[llm]\n[llm.providers.deepseek]\nurl = "https://api.deepseek.com"\n'
        'api_key = "sk-cwd"\nmodel = "deepseek-reasoner"\n', encoding="utf-8")
    assert find_config_file() == other / "rangers.toml"


def test_get_model_raises_clear_error_without_key():
    """无 key 时直接报可定位的错误, 而不是拿 'EMPTY' 去撞 401。"""
    import pytest

    from rangers.llm.factory import get_model

    cfg = _cfg()  # 无 api_key, 无环境变量
    with pytest.raises(ValueError, match="api_key 未配置"):
        get_model(cfg, "chat")


def test_get_model_uses_configured_key():
    from rangers.llm.factory import get_model

    model = get_model(_cfg(api_key="sk-real-key"), "chat")
    assert model.openai_api_key.get_secret_value() == "sk-real-key"
