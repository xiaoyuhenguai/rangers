# 关于知识库

本仓库只包含**方法论**(怎么测、判定标准、证据要求), 不含具体 payload / 指纹 / 绕过技巧。

## 自己装知识

把知识目录放进 `~/.rangers/knowledge/`(或用 `RANGERS_KNOWLEDGE_DIR` 指定):

```text
~/.rangers/knowledge/
  my-pack/          # 目录名就是包名
    sqli.md
    xss.md
  waf-rules/
    bypass.md
```

## 指定给哪个 Agent 用

打开「Agent 与编排 → Agent 库」, 在某个 Agent 卡片上点「知识库」, 勾选要挂的包即可
(内置流程角色也能挂)。勾选关系存在 `~/.rangers/agents.json`, 不写在知识包里 ——
所以哪个知识库给谁用, 在界面上是一目了然的。

勾上「必须读过才允许开始测试」才会进 readiness 门禁; 不勾则可搜可读、但不强制。

## Agent 怎么用它

- `knowledge_search("waf 绕过 编码")` — 先搜, 只回命中片段;
- `knowledge_read(source, section=...)` — 再读那一节正文。
