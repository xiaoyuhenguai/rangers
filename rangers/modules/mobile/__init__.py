"""移动应用测试模块 (二期): APK 静态分析 → 组件/深链/API/密钥 → 报告。"""
from rangers.modules.registry import ModuleSpec, register

register(ModuleSpec(
    name="mobile",
    title="APP 测试",
    description="APK → 原生 AXML/dex 解析 → 导出组件/深链/API 域名/硬编码密钥/签名",
    capabilities=("apk-unpack", "axml-parse", "component-extract",
                  "deeplink-extract", "secret-extract"),
    cli_group="mobile",
    artifact_dir="mobile/<名>/",
    installed=True,
    entry="rangers.modules.mobile.cli:app",
))
