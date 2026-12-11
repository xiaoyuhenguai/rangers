"""资产测绘模块: 公司名/域名/IP → 多源情报 (企业/备案/子域/同IP) + 存活探测 → 资产清单。"""
from rangers.modules.registry import ModuleSpec, register

register(ModuleSpec(
    name="recon",
    title="资产测绘",
    description="公司名/域名/IP → 企业情报(分支/投资/备案域名/小程序/APP) + 备案 + 被动子域 + "
                "同IP反查 + 存活指纹 → assets.csv / candidates.json",
    capabilities=("company-intel", "icp-query", "subdomain", "same-ip", "liveness-probe",
                  "fingerprint", "secret-scan"),
    cli_group="recon",
    artifact_dir="recon/<目标>/",
    installed=True,
    entry="rangers.modules.recon.cli:app",
))
