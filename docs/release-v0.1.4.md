# Rangers v0.1.4 发行说明

> 发布日期：2026-12-29 · 报告去品牌化与开源纯净版修正

本次为合规与去品牌化修正版本：**最终报告不再包含任何第三方漏洞平台名称、表单字段或示例数据**，统一输出中立的《漏洞报告》。

## 变更内容

### 报告输出全面去品牌化

- 报告标题由平台专属名称改为 **`# 漏洞报告`**（草稿/正式标注保持不变）
- 报告文件更名为：
  - 正式报告：`reports/vuln-report.md` + `reports/vuln-report.json`
  - 草稿报告：`reports/vuln-draft.md` + `reports/vuln-draft.json`
- 桌面工作台报告页签、控制台报告页签、CLI 提示、Agent 提示词与工具说明同步改为「漏洞报告」
- 移除提交平台专属字段（参与的活动 / 参与的任务 / 匿名提交），保留通用厂商信息与漏洞详情结构
- 报告模板 `references/report/vuln-report-template.md` 全面改写为中立格式，并清理示例中的真实域名、单位名称与业务数据，改用 `example.com` 等占位信息

### 内部代码清理

- 报告生成模块由平台命名改为 `rangers/report/vuln_report.py`
- 相关导出符号、门禁检查路径、测试用例同步更名，仓库内不再出现平台名称

## 升级说明

- 旧工作区中已生成的旧报告文件不再被识别为最终报告；升级后执行一次报告导出（`rangers report --final` 或界面/Agent 的 `report_export`）即可生成新的 `reports/vuln-report.md`
- 其余功能、配置与工作区格式无变化，可直接覆盖升级

## 下载

| 文件 | 说明 |
|---|---|
| `Rangers.exe` | Windows x64 单文件免安装版 |
| `Rangers-windows-portable.zip` | Windows x64 便携目录版（由 CI 构建） |

## 合规提醒

Rangers 仅用于**已获书面授权**的测试目标。未授权使用可能违法。
