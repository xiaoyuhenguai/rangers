"""模块注册表 (D7): 一期契约 + 二期模块自注册挂载。

一个模块 = 一个 modules/ 下子包, 在其 ``__init__.py`` 里 ``register(ModuleSpec(...))``
即完成挂载 (installed=True, entry 指向它的 typer app)。core / graph / tools
不为任何模块写特判, 接入是纯增量。

candidates.json 契约 (explore 系模块统一产出, 供 sweep / 人工衔接 workspace 初始化)::

    [
      {
        "target": "api.example.com",        # 主标识 (host / AppID / 公司+序号)
        "url": "https://api.example.com",   # 可直接 rangers init 的入口 (可缺省)
        "priority": "high",                 # high | medium | low
        "reasons": ["暴露管理后台", "高危指纹"],  # 定级依据
        "source": "explore"                 # 产出模块名
      }
    ]
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ModuleSpec:
    name: str                       # "explore"
    title: str                      # "全资产探测"
    description: str
    capabilities: tuple[str, ...]
    cli_group: str                  # typer 子命令组名 (rangers <group> ...)
    artifact_dir: str               # 产物目录约定,相对当前工作目录
    phase: int = 2
    installed: bool = False
    entry: str | None = None        # 已安装模块的 typer app 导入路径 "pkg.mod:app"
    capabilities_args: tuple[str, ...] = field(default=())


_REGISTRY: dict[str, ModuleSpec] = {}
_BOOTSTRAPPED = False

# 二期模块包名 — 存在且依赖齐全则自注册为 installed
_KNOWN_PACKAGES = ("miniapp", "mobile", "explore", "sweep", "recon")


def register(spec: ModuleSpec) -> ModuleSpec:
    """模块在包初始化时调用;同名覆盖内置插槽。"""
    _REGISTRY[spec.name] = spec
    return spec


def _builtin_slots() -> list[ModuleSpec]:
    return [
        ModuleSpec(
            name="explore",
            title="域名资产探测",
            description="根域名 → 被动子域名(crt.sh/certspotter) + 只读 GET 探测 → 存活/指纹/密钥/敏感路径 → 候选清单",
            capabilities=("subdomain-collect", "liveness-probe", "fingerprint",
                          "secret-scan", "sensitive-path"),
            cli_group="explore",
            artifact_dir="explore/<域名>/",
        ),
        ModuleSpec(
            name="recon",
            title="资产测绘",
            description="公司名/域名/IP → 企业情报(分支机构/对外投资/备案域名/小程序/APP) + 备案 + 子域 + 同IP反查 + 存活指纹 → candidates.json",
            capabilities=("company-intel", "icp-query", "same-ip", "subdomain",
                          "liveness-probe", "fingerprint"),
            cli_group="recon",
            artifact_dir="recon/<目标>/",
        ),
        ModuleSpec(
            name="sweep",
            title="全量测试联动",
            description="explore 资产清单 → 按优先级批量初始化 workspace → 并行评估 → 汇总报告",
            capabilities=("batch-init", "parallel-assess", "aggregate"),
            cli_group="sweep",
            artifact_dir="sweep/<公司>/",
        ),
        ModuleSpec(
            name="miniapp",
            title="小程序测试",
            description="小程序名/AppID → wxapkg 解包 → API 域名清单 + 硬编码密钥",
            capabilities=("wxapkg-unpack", "api-extract", "secret-extract"),
            cli_group="miniapp",
            artifact_dir="miniapp/<名>/",
        ),
        ModuleSpec(
            name="mobile",
            title="APP 测试",
            description="APK 静态分析 → 组件/深链/硬编码密钥/API 端点 + 后端接口测试",
            capabilities=("apk-unpack", "axml-parse", "component-extract", "secret-extract"),
            cli_group="mobile",
            artifact_dir="mobile/<名>/",
        ),
    ]


def _bootstrap() -> None:
    """导入已知模块包让其自注册;导入失败 (依赖缺失/未实现) 保留占位插槽。"""
    global _BOOTSTRAPPED
    if _BOOTSTRAPPED:
        return
    _BOOTSTRAPPED = True
    for spec in _builtin_slots():
        _REGISTRY.setdefault(spec.name, spec)
    for name in _KNOWN_PACKAGES:
        try:
            importlib.import_module(f"rangers.modules.{name}")
        except Exception:
            continue


def iter_modules() -> list[ModuleSpec]:
    _bootstrap()
    return sorted(_REGISTRY.values(), key=lambda s: s.name)


def get(name: str) -> ModuleSpec | None:
    _bootstrap()
    return _REGISTRY.get(name)


def load_cli_groups() -> list[tuple[ModuleSpec, object]]:
    """导入已安装模块的 typer 子命令组;未安装的插槽不返回。"""
    groups: list[tuple[ModuleSpec, object]] = []
    for spec in iter_modules():
        if not (spec.installed and spec.entry):
            continue
        mod_path, _, attr = spec.entry.partition(":")
        try:
            app = getattr(importlib.import_module(mod_path), attr or "app")
        except Exception:
            continue
        groups.append((spec, app))
    return groups
