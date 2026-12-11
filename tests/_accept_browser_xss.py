"""一次性验收 runner — T03 (真实浏览器执行无害标记确认反射型 XSS)。

对照 MIGRATION_ACCEPTANCE.md T03:
  浏览器执行专用无害标记并记录上下文; 反射本身保持 candidate; 无浏览器能力时
  保留待验证 (BLOCKED 需写明缺失的外部条件)。

设计约束 (DESIGN.md D8/D11): 不自研 CDP 爬虫; 浏览器走可选 MCP 适配器
(默认 `npx @playwright/mcp@latest` 经 langchain-mcp-adapters)。

用法 (在仓库根目录执行):
  .venv\Scripts\python.exe tests\_accept_browser_xss.py [--cmd "npx @playwright/mcp@latest"]
  --cmd 覆盖 rangers.toml 的 [browser_mcp] command (stdio server), 不修改配置文件。

退出码:
  0 = 浏览器执行专用无害标记成功, receipt 落库, finding 升 confirmed (T03 通过)
  2 = 缺少外部条件: 未配 [browser_mcp] 或未装 langchain-mcp-adapters (如实输出)
  3 = 浏览器可用但标记未按预期执行 (收到 blocked reason), 保留 candidate
  1 = 其他执行错误
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ["NO_PROXY"] = ",".join(filter(None, (os.environ.get("NO_PROXY", ""), "127.0.0.1", "localhost")))
os.environ["no_proxy"] = os.environ["NO_PROXY"]

from tests.conftest import VulnAppHandler  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", default=None, help="浏览器 MCP stdio server 命令 (默认取 rangers.toml [browser_mcp])")
    args = ap.parse_args()

    from rangers.config import load_config
    cfg = load_config()
    if args.cmd:
        cfg.browser_mcp.enabled = True
        cfg.browser_mcp.command = args.cmd
        cfg.browser_mcp.url = ""

    from rangers.tools.mcp_adapter import BrowserMcpAdapter
    adapter = BrowserMcpAdapter(cfg)
    if not adapter.available():
        bm = cfg.browser_mcp
        if not bm.enabled or not (bm.command or bm.url):
            print("[accept-xss] BLOCKED: [browser_mcp] 未配置 (rangers.toml 或 --cmd) — T03 无法执行真实浏览器验收")
        else:
            print("[accept-xss] BLOCKED: langchain-mcp-adapters 未安装 — pip install langchain-mcp-adapters")
        print("[accept-xss] 反射 XSS 候选保持 candidate, 不宣称浏览器确认")
        return 2

    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnAppHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    print(f"[accept-xss] 本地靶场就绪 {origin}  (浏览器: {cfg.browser_mcp.command})")
    try:
        from rangers.agent_chat.tools import make_tools
        from rangers.core.paths import DB_NAME, create_workspace
        from rangers.core.state import StateRepo

        ws = create_workspace("accept-browser-xss")
        repo = StateRepo(ws / DB_NAME)
        repo.create_run(origin, platform="web")
        repo.add_scope_origin("http", "127.0.0.1", port, note="local lab")
        tools = {t.name: t for t in make_tools(repo, ws, cfg)}

        # 1) 真实流量: /user 反射参数 id — 基线 + 含 <script> 的探针
        probe_q = "%3Cscript%3Ealert(1)%3C/script%3E"
        r_base = json.loads(tools["http_request"].invoke({"method": "GET", "url": origin + "/user?id=1"}))
        r_probe = json.loads(tools["http_request"].invoke({"method": "GET", "url": origin + "/user?id=" + probe_q}))
        if "traffic_id" not in r_base or "traffic_id" not in r_probe:
            print(f"[accept-xss] 无法采集流量: {r_base} {r_probe}")
            return 1

        # 2) 记录 XSS candidate (反射差异信号, 未确认)
        rec = json.loads(tools["record_finding"].invoke({
            "title": "reflected XSS candidate /user?id", "vuln_class": "xss", "severity": "high",
            "traffic_ids": [r_base["traffic_id"], r_probe["traffic_id"]],
            "evidence_summary": "Only the probe reflects an unescaped script payload in an HTML body",
            "probe_label": "reflected:/user?id",
        }))
        if not rec.get("ok"):
            print(f"[accept-xss] record_finding 失败: {rec}")
            return 1
        finding_id = rec["finding_id"]
        print(f"[accept-xss] candidate={finding_id} baseline={r_base['traffic_id']}")

        # 3) 浏览器执行专用无害标记 (verify_xss 自建 marker, 不执行上一步 alert payload)
        from rangers.tools.browser_verify import verify_xss
        result = verify_xss(repo, ws, cfg, finding_id, r_base["traffic_id"], "id", adapter=adapter)
        print(f"[accept-xss] verify_xss -> {json.dumps(result, ensure_ascii=False)}")
        if result.get("status") == "confirmed":
            print(f"[accept-xss] T03 PASS: 无害标记 {result['receipt']} 在浏览器 HTML 上下文执行, finding 已升 confirmed")
            return 0
        reason = result.get("reason", result)
        print(f"[accept-xss] BLOCKED: 浏览器可用但标记未确认执行 -> {reason}")
        return 3
    finally:
        server.shutdown()


if __name__ == "__main__":
    sys.exit(main())
