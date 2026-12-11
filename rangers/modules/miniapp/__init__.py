"""小程序测试模块 (二期): wxapkg 解包 → API 域名 + 硬编码密钥 → 报告。"""
from rangers.modules.registry import ModuleSpec, register

register(ModuleSpec(
    name="miniapp",
    title="小程序测试",
    description="PC 微信缓存 wxapkg → 解包 (V1MM 自动解密) → API 域名清单 + 硬编码密钥",
    capabilities=("cache-scan", "wxapkg-unpack", "api-extract", "secret-extract"),
    cli_group="miniapp",
    artifact_dir="miniapp/<名>/",
    installed=True,
    entry="rangers.modules.miniapp.cli:app",
))
