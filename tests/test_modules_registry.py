"""modules: 二期插槽注册表。"""
from rangers.modules import registry
from rangers.modules.registry import ModuleSpec, get, iter_modules, register


def test_builtin_slots_present():
    names = {s.name for s in iter_modules()}
    assert {"explore", "sweep", "miniapp", "mobile"} <= names
    # 二期模块全部实现: installed + entry 可导入
    for name in ("miniapp", "mobile", "explore", "sweep"):
        spec = get(name)
        assert spec is not None
        assert spec.installed is True
        assert spec.entry
        assert spec.artifact_dir.startswith(f"{name}/")
        assert spec.capabilities


def test_register_overrides_and_load_cli_groups_skips_uninstalled():
    register(ModuleSpec(
        name="miniapp", title="小程序测试", description="x",
        capabilities=("wxapkg-unpack",), cli_group="miniapp",
        artifact_dir="miniapp/<名>/", installed=True,
        entry="tests._no_such_module:app",
    ))
    spec = get("miniapp")
    assert spec.installed is True
    # entry 导入失败 → load_cli_groups 静默跳过,不抛错
    groups = registry.load_cli_groups()
    assert all(s.name != "miniapp" for s, _ in groups)


def test_candidates_contract_documented():
    import inspect

    src = inspect.getsource(registry)
    assert "candidates.json" in src
    assert '"priority"' in src
