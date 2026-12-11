"""站点 XHR 抓包工具 —— 用内置 Playwright 打开页面, 打印全部异步接口 (站点改版时重新摸接口)。

背景: `rangers/tools/sources/` 里的接口 (风鸟/爱站/站长之家) 是逆向出来的, 站点改版后会失效。
本工具复用同样的登录态 cookie, 直接看页面真实发出的 XHR: method / URL / 请求体 / 关键请求头 /
响应片段 —— 据此更新对应源的常量与解析即可。

用法:
  # 抓风鸟企业搜索页的接口 (cookie 从 rangers.toml [sources.riskbird] 读)
  .venv\\Scripts\\python.exe tools/capture_site_api.py --source riskbird --url "https://www.riskbird.com/"
  # 指定任意页面 + 交互: 先聚焦输入框输入关键词再回车
  ... --url "https://www.riskbird.com/" --focus "input.el-input__inner" --type "某某科技有限公司"
  # 也可以直接给裸 cookie
  ... --url "https://whois.chinaz.com/example.com" --cookie "a=b; c=d"
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
SKIP_HEADERS = {"cookie", "user-agent", "accept-encoding", "accept-language", "sec-ch-ua",
                "sec-ch-ua-mobile", "sec-ch-ua-platform"}


MULTI_SUFFIX = ("com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "com.tw")


def registrable(host: str) -> str:
    """根域 (tool.chinaz.com → chinaz.com): cookie 要挂根域才会被带上。"""
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    if any(host.endswith("." + s) for s in MULTI_SUFFIX):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def cookies_for(cookie_raw: str, domain: str) -> list[dict]:
    """把 Cookie 串转成 playwright cookie; domain 必须是**根域** (否则子域页面不会带上)。"""
    root = "." + registrable(domain.lstrip("."))
    out = []
    for part in (cookie_raw or "").split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        name, _, value = part.partition("=")
        name, value = name.strip(), value.strip()
        if not name or name.lower().startswith("x-canary"):
            continue
        out.append({"name": name, "value": value, "domain": root, "path": "/"})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="要打开的页面")
    ap.add_argument("--source", default="", help="cookie 来源: aizhan/chinaz/riskbird (读 rangers.toml)")
    ap.add_argument("--cookie", default="", help="直接给 cookie 串 (与 --source 二选一)")
    ap.add_argument("--focus", default="", help="可选: 先聚焦该 CSS 选择器 (绕过遮挡点击)")
    ap.add_argument("--type", dest="text", default="", help="可选: 输入文本后回车")
    ap.add_argument("--filter", default="/api/", help="只打印 URL 含该子串的请求; 传 * 表示全部")
    ap.add_argument("--xhr-only", action="store_true", help="只看 XHR/fetch (抓站点 AJAX 接口用)")
    ap.add_argument("--wait", type=float, default=6.0, help="每次等待秒数")
    ap.add_argument("--headful", action="store_true", help="显示浏览器窗口 (调试用)")
    args = ap.parse_args()

    cookie_raw = args.cookie
    if not cookie_raw and args.source:
        from rangers.config import load_config

        cookie_raw = load_config().source_cookie(args.source)
    if not cookie_raw:
        print("[warn] 没有 cookie (--cookie 或 --source) —— 需要登录态的接口可能返回未登录数据")

    domain = args.url.split("//", 1)[-1].split("/")[0]
    events: list[dict] = []

    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=not args.headful)
        ctx = browser.new_context(user_agent=UA, locale="zh-CN",
                                  viewport={"width": 1440, "height": 900})
        if cookie_raw:
            ctx.add_cookies(cookies_for(cookie_raw, domain))
        page = ctx.new_page()

        def on_request(req):
            if req.resource_type not in ("xhr", "fetch", "document"):
                return
            if args.xhr_only and req.resource_type not in ("xhr", "fetch"):
                return
            if args.filter not in ("*", "") and args.filter not in req.url:
                return
            events.append({"kind": "req", "method": req.method, "url": req.url,
                           "post": (req.post_data or "")[:300],
                           "headers": {k: v[:100] for k, v in req.headers.items()
                                       if k.lower() not in SKIP_HEADERS}})

        def on_response(resp):
            if args.xhr_only and resp.request.resource_type not in ("xhr", "fetch"):
                return
            if args.filter not in ("*", "") and args.filter not in resp.url:
                return
            try:
                body = resp.text()[:500]
            except Exception as exc:
                body = f"<{type(exc).__name__}>"
            events.append({"kind": "resp", "status": resp.status, "url": resp.url, "body": body})

        page.on("request", on_request)
        page.on("response", on_response)
        page.goto(args.url, wait_until="domcontentloaded", timeout=60_000)
        page.wait_for_timeout(int(args.wait * 1000))
        if args.focus:
            try:
                page.eval_on_selector(args.focus, "el => el.focus()")
                if args.text:
                    page.keyboard.type(args.text, delay=60)
                    page.wait_for_timeout(1200)
                    page.keyboard.press("Enter")
                page.wait_for_timeout(int(args.wait * 1000))
            except Exception as exc:
                print(f"[warn] 交互失败: {str(exc)[:80]}")
        print(f"页面 URL: {page.url[:120]}  标题: {page.title()[:60]}")
        ctx.close()
        browser.close()

    print(f"\n=== 命中 {args.filter} 的交互 ({len(events)} 条) ===")
    for e in events:
        if e["kind"] == "resp":
            print(f"RESP {e['status']} {e['url'][:120]}")
            print(f"     {e['body'][:300]}")
        else:
            print(f"REQ  {e['method']:5s} {e['url'][:120]}")
            if e["post"]:
                print(f"     body: {e['post'][:220]}")
            if e["headers"]:
                print(f"     headers: {json.dumps(e['headers'], ensure_ascii=False)[:240]}")
    if not events:
        print("(没抓到匹配请求 —— 试试换 --filter 或加 --focus/--type 触发查询)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
