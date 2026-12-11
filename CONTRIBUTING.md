# 贡献指南

## 开发环境

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -e ".[dev,desktop]"
pytest -q
```

测试会起本地靶场，不需要外网；如果跑全量较慢，可以只跑相关文件：

```bash
pytest tests/test_agent_fidelity.py -q
```

## 提交前

1. `pytest -q` 全绿；
2. 新增行为要有测试（尤其是门禁、证据纪律相关的逻辑）；
3. 不要提交 `rangers.toml`、`projects/`、`*.sqlite`、日志与证据目录；
4. 涉及真实目标的数据（域名、IP、凭证）不要写进代码或测试。

## 代码风格

- Python 3.11+，类型标注尽量写；
- 注释解释"为什么"，不要复述代码；
- 与安全判定相关的改动，请在 PR 里说明它如何影响门禁/覆盖率。

## 报告问题

请附上：复现步骤、期望结果、实际结果、`rangers doctor` 输出（脱敏后）。
