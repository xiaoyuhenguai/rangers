---
tech_stack:
- web
cwe_ids: []
chains_with:
- sqli
- xss
- idor
severity_boost: {}
whenToUse: 把候选发现用多份独立证据复现为终态
preconditions:
- 存在 candidate 发现
procedure:
- 独立重放
- 结构化证据 (成对流量/控制值)
- 证伪对照
stopConditions:
- 无法独立重放则保持 candidate
---

# 多方法交叉验证与误报过滤
> **ID**: M19  <!-- 总索引 references/INDEX.md -->

> 用于 `verification-agent`（复现/确认前）。
> 素材蒸馏自 aimy-skill `tools/enhanced_verify.py`（5+ payload 交叉验证）+ `false_positive_filter.py` + `verification_oracle.py`。
> 与 `methodology/http-protocol.md`、`knowledge-records/` 配套。

## 0. 证据门槛（先读）

- **单一方法通过 ≠ 确认**：至少两个**独立方法**互相印证才提交 `reproduced`/`confirmed`。
- 每一步都走 baseline→control→变体，且**重复样本稳定**（复用 上游平台 的 repeated-sample 稳定性检查）。
- 确认的门槛高于候选：宁可留 candidate，不污染最终链。

## 1. 交叉验证方法（5+）

| 方法 | 做法 | 适用 |
| --- | --- | --- |
| value differential | baseline 无害值 vs 反向值，响应是否分叉 | 通用 |
| error-based | 触发后端错误特征（SQL/解析器报错） | SQLi / 解析器 |
| boolean differential | 真/假谓词响应分离 | 盲注 |
| time-based | 可控延迟（时间盲注） | 时间型注入 |
| marker / reflection | 标记回显 | XSS / 注入 |
| oast | 带外回调 | 盲 SSRF / XXE / JNDI |

至少 **2-3 个独立方法**确认，且响应差异与 baseline 分离、重复样本稳定。

## 2. 误报过滤

- 排除环境差异（网络波动/限流/时序抖动）→ 重复样本稳定性检查。
- 排除"框架/过滤器默认行为"被当成漏洞（如统一 404 页、CSRF token 刷新）。
- 区分真实漏洞 vs 无害响应差异；单一角度命中按 `candidate` 保留。

