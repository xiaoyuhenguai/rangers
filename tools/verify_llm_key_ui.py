"""真机验证: 打包版界面里能不能填模型 API Key (用户实测反馈"设置里不能填密钥")。

做法: 用打包好的 exe 起界面 (DETACHED_PROCESS = 真双击处境) → Playwright 打开设置 →
在 DeepSeek 那一行粘贴 key → 点【保存】→ 断言:
  · 保存前显示 "Key 未配置" + 顶部告警;
  · 输入框真的存在且可输入 (以前这里写的是"只读 (rangers.toml)", 根本没法填);
  · 保存后 chip 变 "Key 已配置"、告警消失;
  · 安装目录里的 rangers.toml 真的写进了这个 key (且只改这一行, cookie 段没被动);
  · 界面/接口都不回吐明文 key (只有掩码)。
测完把配置文件还原成原来的样子。

用法: .venv\\Scripts\\python.exe tools/verify_llm_key_ui.py [--exe dist\\Rangers\\Rangers.exe]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_KEY = "sk-ui-verify-0123456789abcdef"
FAIL: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}", flush=True)
    if not ok:
        FAIL.append(label)


def listening_port(pid: int) -> int | None:
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"(Get-NetTCPConnection -State Listen -OwningProcess {pid} "
         "-ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty LocalPort)"],
        capture_output=True, text=True, timeout=30)
    text = (out.stdout or "").strip()
    return int(text) if text.isdigit() else None


def get_json(port: int, path: str):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=str(ROOT / "dist" / "Rangers" / "Rangers.exe"))
    ap.add_argument("--source", action="store_true",
                    help="改用源码跑 (不需要重新打包; 配置用临时目录里的副本, 不碰仓库配置)")
    args = ap.parse_args()

    proc = None
    tmp_cfg_dir = ROOT / "tmp" / "llm-key-ui"
    if args.source:
        import shutil

        tmp_cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg = tmp_cfg_dir / "rangers.toml"
        shutil.copyfile(ROOT / "rangers.example.toml", cfg)
        port = 7997
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        env["PYTHONIOENCODING"] = "utf-8"
        print(f"=== 1. 用源码起界面 (cwd={tmp_cfg_dir}, 配置={cfg.name}) ===")
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "--factory", "--host", "127.0.0.1",
             "--port", str(port), "--log-level", "warning",
             "rangers.desktop.server:create_desktop_app"],
            cwd=str(tmp_cfg_dir), env=env)
        app_dir = tmp_cfg_dir
    else:
        exe = Path(args.exe)
        if not exe.is_file():
            print(f"找不到 {exe} — 先跑 tools/pack/build_win.py, 或用 --source")
            return 1
        app_dir = exe.parent
        cfg = app_dir / "rangers.toml"
        print("=== 1. 启动打包版界面 (DETACHED_PROCESS, 模拟双击) ===")
        DETACHED_PROCESS = 0x00000008
        proc = subprocess.Popen([str(exe)], cwd=str(app_dir), creationflags=DETACHED_PROCESS,
                                stdin=subprocess.DEVNULL, close_fds=True)
        port = None

    original = cfg.read_text(encoding="utf-8")
    try:
        if not args.source:
            deadline = time.time() + 90
            while time.time() < deadline and proc.poll() is None:
                port = listening_port(proc.pid)
                if port:
                    break
                time.sleep(1.5)
        else:
            deadline = time.time() + 60
            while time.time() < deadline:
                try:
                    get_json(port, "/api/task-types")
                    break
                except Exception:
                    time.sleep(1.0)
        check("界面已启动并监听", bool(port), f"127.0.0.1:{port}")
        if not port:
            return 1

        before = next(p for p in get_json(port, "/api/settings/llm/providers")["providers"]
                      if p["name"] == "deepseek")
        print(f"  保存前: api_key_set={before['api_key_set']} can_set_key={before.get('can_set_key')}")
        check("内置厂商允许在界面里填 key (can_set_key)", before.get("can_set_key") is True)

        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
            console_errors: list[str] = []
            page.on("pageerror", lambda exc: console_errors.append(str(exc)))
            page.on("console", lambda msg: console_errors.append(msg.text)
                    if msg.type == "error" else None)
            page.goto(f"http://127.0.0.1:{port}/", wait_until="domcontentloaded")
            page.wait_for_selector("#rangers-settings-fab", timeout=20_000)
            page.click("#rangers-settings-fab")
            page.wait_for_selector(".provider-row", timeout=15_000)
            page.wait_for_timeout(600)

            note = page.inner_text(".s-note")
            print(f"  顶部提示: {note.strip()[:70]}")
            check("未配置时常提示要填 Key", "还没有配置任何模型 Key" in note, note.strip()[:40])

            row = page.locator('.provider-row[data-name="deepseek"]')
            check("内置厂商行有 Key 输入框", row.locator("[data-key-input]").count() == 1)
            check("行内显示 Key 未配置", "Key 未配置" in row.inner_text())
            check("页面无 JS 报错", not console_errors, "; ".join(console_errors[:2]))

            # 排版: 输入框与保存按钮真的在弹窗可视区内、尺寸正常 (不靠肉眼)
            card = page.locator(".settings-card").bounding_box()
            box = row.locator("[data-key-input]").bounding_box()
            btn_box = row.locator('[data-act="savekey"]').bounding_box()
            print(f"  卡片={card} 输入框={box} 按钮={btn_box}")
            check("Key 输入框可见且宽度正常",
                  bool(box) and box["width"] > 100 and box["height"] > 20)
            check("输入框与按钮在弹窗内 (没被挤出/裁掉)",
                  bool(card and box and btn_box)
                  and box["x"] >= card["x"] and box["x"] + box["width"] <= card["x"] + card["width"]
                  and btn_box["x"] + btn_box["width"] <= card["x"] + card["width"] + 1)
            check("输入框与按钮不重叠",
                  bool(box and btn_box) and box["x"] + box["width"] <= btn_box["x"] + 2)

            row.locator("[data-key-input]").fill(TEST_KEY)
            row.locator('[data-act="savekey"]').click()
            page.wait_for_timeout(2500)
            row_text = page.locator('.provider-row[data-name="deepseek"]').inner_text()
            print(f"  保存后行文本: {row_text.splitlines()[:4]}")
            check("保存后显示 Key 已配置", "Key 已配置" in row_text, row_text.replace("\n", " ")[:80])
            check("保存后掩码可见 (非明文)",
                  "sk-ui" in row_text and TEST_KEY not in row_text,
                  row_text.replace("\n", " ")[:80])
            body_text = page.inner_text("#settings-body")
            check("界面里不出现明文 key", TEST_KEY not in body_text)
            page.screenshot(path=str(ROOT / "tmp" / "llm_key_ui.png"))
            browser.close()
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=20)
            except Exception:
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               capture_output=True)

    print("=== 2. 配置文件真的写进去了 (且没写坏别的段) ===")
    text = cfg.read_text(encoding="utf-8")
    import tomllib

    data = tomllib.loads(text)
    check("rangers.toml 里 key 已保存",
          data["llm"]["providers"]["deepseek"]["api_key"] == TEST_KEY)
    check("只有目标厂商写入了 key 值",
          text.count(f'api_key = "{TEST_KEY}"') == 1
          and all((v.get("api_key") or "") == ""
                  for k, v in data["llm"]["providers"].items() if k != "deepseek"))
    check("其它段未被破坏 (sources/llm.roles 仍在)",
          "[sources.riskbird]" in text and "[llm.roles]" in text)
    check("写了 .bak 备份", cfg.with_suffix(".toml.bak").is_file())

    cfg.write_text(original, encoding="utf-8")           # 还原成出厂空配置
    restored = tomllib.loads(cfg.read_text(encoding="utf-8"))
    check("验证后配置已还原 (key 为空)",
          restored["llm"]["providers"]["deepseek"]["api_key"] == "")

    print()
    if FAIL:
        print(f"结果: {len(FAIL)} 项失败 -> {FAIL}")
        return 1
    print("结果: 界面填 Key 全流程通过 (截图 tmp/llm_key_ui.png)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
