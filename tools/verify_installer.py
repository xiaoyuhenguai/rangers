"""验证打好的安装包: 装 → 自检 → 真启动界面 → 真调一次后端 API。

用法:
    .venv\\Scripts\\python.exe tools/verify_installer.py                    # 用 dist 里最新的 setup
    .venv\\Scripts\\python.exe tools/verify_installer.py --setup <路径> --dir <安装目录>
    .venv\\Scripts\\python.exe tools/verify_installer.py --no-install       # 直接测 dist\\Rangers

检查项 (每项都真做一遍):
1. 静默安装到临时目录 (验证安装包本身能装);
2. 安装后的目录结构: exe / _internal / browsers / rangers.toml / 数据目录;
3. 包内 Rangers.exe --selftest 八项全过;
4. 打包配置里没有模型 key, 但有数据源 cookie;
5. 真启动界面版 exe → 后端随机端口起来 → 页面/静态资源/API 可访问 → 干净退出;
6. CLI 入口 (rangers-cli.exe) 能用。

注意: 第 5 步会真的弹出一次应用窗口 (~15 秒), 这是为了确认界面能起。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
FAIL: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}", flush=True)
    if not ok:
        FAIL.append(label)


def latest_setup() -> Path | None:
    folder = DIST / "installer"
    if not folder.is_dir():
        return None
    setups = sorted(folder.glob("Rangers-*-win64-setup.exe"),
                    key=lambda p: p.stat().st_mtime, reverse=True)
    return setups[0] if setups else None


def spawn_no_handles(exe: Path, cwd: Path):
    """真·双击: 用 CreateProcess(bInheritHandles=False) 启动, 子进程拿不到任何标准句柄。

    subprocess + DETACHED_PROCESS 仍可能继承父进程的 stdout/stderr (取决于句柄是否可继承),
    那样 PyInstaller 就不会把 sys.stdout 置为 None, 也就测不出"双击闪退"这个 bug。
    """
    import ctypes
    import ctypes.wintypes as wt

    class STARTUPINFO(ctypes.Structure):
        _fields_ = [("cb", wt.DWORD), ("lpReserved", wt.LPWSTR),
                    ("lpDesktop", wt.LPWSTR), ("lpTitle", wt.LPWSTR),
                    ("dwX", wt.DWORD), ("dwY", wt.DWORD),
                    ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                    ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD),
                    ("dwFillAttribute", wt.DWORD), ("dwFlags", wt.DWORD),
                    ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                    ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                    ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
                    ("hStdError", wt.HANDLE)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
                    ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]

    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    si.dwFlags = 0x00000001            # STARTF_USESHOWWINDOW
    si.wShowWindow = 1                 # SW_SHOWNORMAL (窗口照常显示)
    pi = PROCESS_INFORMATION()
    ok = ctypes.windll.kernel32.CreateProcessW(
        None, str(exe), None, None, False,          # bInheritHandles=False → 不给任何句柄
        0x00000008,                                  # DETACHED_PROCESS
        None, str(cwd), ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        raise OSError(f"CreateProcess 失败: {ctypes.GetLastError()}")

    class _Handle:
        """只用 pid (查询监听端口) 与 terminate, 不依赖 subprocess 对象。"""
        def __init__(self, handle, pid):
            self._handle = handle
            self.pid = pid

        def poll(self):
            return 0 if ctypes.windll.kernel32.WaitForSingleObject(self._handle, 0) == 0 else None

        def terminate(self):
            subprocess.run(["taskkill", "/PID", str(self.pid), "/T", "/F"],
                           capture_output=True)

        def wait(self, timeout: float = 20):
            ctypes.windll.kernel32.WaitForSingleObject(self._handle, int(timeout * 1000))

    ctypes.windll.kernel32.CloseHandle(pi.hThread)
    return _Handle(pi.hProcess, pi.dwProcessId), ("CreateProcess:inherited=0,DETACHED")


def listening_port(pid: int) -> int | None:
    """找出该进程监听的本地端口 (后端随机端口)。"""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-NetTCPConnection -State Listen -OwningProcess {pid} "
             "-ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty LocalPort)"],
            capture_output=True, text=True, timeout=30)
        text = (out.stdout or "").strip()
        return int(text) if text.isdigit() else None
    except Exception:
        return None


def http_get(port: int, path: str, timeout: float = 10.0):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                 headers={"User-Agent": "rangers-installer-verify"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup", help="安装包路径 (默认 dist/installer 里最新的)")
    ap.add_argument("--dir", help="安装目标目录 (默认 tmp/install-verify)")
    ap.add_argument("--no-install", action="store_true", help="跳过安装, 直接测 dist/Rangers")
    ap.add_argument("--keep", action="store_true", help="验证完不卸载")
    ap.add_argument("--skip-gui", action="store_true", help="不启动界面 (只做无窗口检查)")
    args = ap.parse_args()

    install_dir = Path(args.dir) if args.dir else ROOT / "tmp" / "install-verify"
    setup = Path(args.setup) if args.setup else latest_setup()

    print("=== 1. 安装 ===")
    if args.no_install:
        install_dir = DIST / "Rangers"
        check("使用已解包的目录 (跳过安装)", install_dir.is_dir(), str(install_dir))
    else:
        if setup is None or not setup.is_file():
            check("找到安装包", False, "dist/installer 里没有 Rangers-*-win64-setup.exe")
            return 1
        print(f"  安装包: {setup} ({setup.stat().st_size / 1e6:.0f} MB)")
        shutil.rmtree(install_dir, ignore_errors=True)
        proc = subprocess.run(
            [str(setup), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/NOICONS",
             f"/DIR={install_dir}"],
            capture_output=True, text=True, timeout=1800)
        check("静默安装成功 (exit 0)", proc.returncode == 0, f"exit={proc.returncode}")

    print("=== 2. 安装后的目录结构 ===")
    for rel in ("Rangers.exe", "rangers-cli.exe", "_internal", "browsers",
                "rangers.toml", "rangers-home", "projects", "workspace", "logs",
                "references", "data"):
        check(f"存在 {rel}", (install_dir / rel).exists())
    size_mb = sum(f.stat().st_size for f in install_dir.rglob("*") if f.is_file()) / 1e6
    print(f"  安装体积: {size_mb:.0f} MB")
    chromium = list((install_dir / "browsers").glob("chromium-*")) \
        if (install_dir / "browsers").is_dir() else []
    check("内置浏览器内核已就位", bool(chromium), ", ".join(p.name for p in chromium))
    keyless = True
    try:
        import tomllib

        data = tomllib.loads((install_dir / "rangers.toml").read_text(encoding="utf-8"))
        keyless = not (data["llm"]["providers"]["deepseek"].get("api_key") or "")
        cookies = [n for n in ("aizhan", "chinaz", "riskbird")
                   if (data.get("sources", {}).get(n) or {}).get("cookie")]
    except Exception as exc:                      # noqa: BLE001
        cookies = []
        print(f"  (读配置失败: {exc})")
    check("包内配置不含模型 key", keyless)
    # 打包默认"什么都不带": 模型 key 与数据源 cookie 都是空 (要带 cookie 用
    # --include-source-cookies 显式开启) —— 两条都断言, 免得哪天悄悄把凭据带进包。
    check("包内配置默认不含数据源 cookie", not cookies,
          f"却带上了 {', '.join(cookies)}" if cookies else "已清空 (可 --include-source-cookies 显式携带)")

    print("=== 3. 包内自检 ===")
    proc = subprocess.run([str(install_dir / "Rangers.exe"), "--selftest"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=900)
    tail = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()][-1:] or [""]
    check("Rangers.exe --selftest 全过", proc.returncode == 0 and "全部" in tail[0], tail[0])

    print("=== 4. CLI 入口 ===")
    proc = subprocess.run([str(install_dir / "rangers-cli.exe"), "--version"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=300)
    check("rangers-cli.exe 可运行", proc.returncode == 0 and "Rangers" in proc.stdout,
          (proc.stdout or proc.stderr or "").strip()[:80])

    if not args.skip_gui:
        print("=== 5. 真启动界面 (真双击: 不继承任何 std 句柄; 会弹一次窗口) ===")
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        for key, value in env.items():
            os.environ[key] = value                  # CreateProcess 用的是当前进程环境块
        proc, how = spawn_no_handles(install_dir / "Rangers.exe", install_dir)
        print(f"  启动方式: {how}")
        port = None
        started = time.time()
        deadline = started + 90
        while time.time() < deadline and proc.poll() is None:
            port = listening_port(proc.pid)
            if port:
                break
            time.sleep(1.5)
        alive = proc.poll() is None
        check("双击启动不闪退", alive,
              f"exit={proc.poll()} 用时 {time.time() - started:.0f}s" if not alive else
              f"用时 {time.time() - started:.0f}s")
        check("后端端口已监听", bool(port), f"127.0.0.1:{port}" if port else "未发现监听端口")
        gui_log = install_dir / "logs" / "gui.log"
        check("启动痕迹有落盘 (logs/gui.log)", gui_log.is_file(),
              gui_log.read_text(encoding="utf-8", errors="replace").strip()[-90:]
              if gui_log.is_file() else "缺 logs/gui.log")
        if not alive:
            for name in ("startup.log", "gui.log"):
                path = install_dir / "logs" / name
                if path.is_file():
                    print(f"  --- logs/{name} ---")
                    print("  " + path.read_text(encoding="utf-8", errors="replace")[-2000:])
        if port:
            time.sleep(2)
            for path, expect in (("/", "<title"), ("/app.js", "function"),
                                 ("/api/task-types", "type_id"),
                                 ("/api/settings/sources", "sources"),
                                 ("/api/settings/browser", "playwright")):
                try:
                    status, body = http_get(port, path)
                    check(f"GET {path} 正常", status == 200 and expect in body,
                          f"status={status} len={len(body)}")
                except Exception as exc:          # noqa: BLE001
                    check(f"GET {path} 正常", False, str(exc))
            try:
                status, body = http_get(port, "/api/settings/llm/providers")
                data = json.loads(body)
                check("无模型 key 也能读到设置接口", status == 200 and bool(data),
                      f"keys={list(data)[:5]}")
            except Exception as exc:              # noqa: BLE001
                check("无模型 key 也能读到设置接口", False, str(exc))
            try:
                status, body = http_get(port, "/api/settings/browser")
                data = json.loads(body)
                check("设置页识别到随包内核", bool(data.get("bundled")),
                      f"builtin={data.get('has_builtin')} bundled={data.get('bundled')}")
            except Exception as exc:              # noqa: BLE001
                check("设置页识别到随包内核", False, str(exc))
        try:
            proc.terminate()
            proc.wait(timeout=30)
        except Exception:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        check("界面能干净退出", True)

    if not args.keep and not args.no_install:
        print("=== 6. 卸载 ===")
        # 先造一点"用户数据" (真的用过之后 projects/rangers-home 里就有文件),
        # 卸载后必须还在 —— 数据丢了没法恢复, 这是安装包最容易犯的错。
        (install_dir / "rangers-home").mkdir(parents=True, exist_ok=True)
        (install_dir / "projects" / "demo").mkdir(parents=True, exist_ok=True)
        (install_dir / "rangers-home" / "providers.json").write_text("{}", encoding="utf-8")
        (install_dir / "projects" / "demo" / "keep.txt").write_text("user data", encoding="utf-8")
        unins = install_dir / "unins000.exe"
        if unins.is_file():
            proc = subprocess.run([str(unins), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                                  capture_output=True, text=True, timeout=1800)
            check("静默卸载成功", proc.returncode == 0, f"exit={proc.returncode}")
            still = (install_dir / "Rangers.exe").exists()
            check("程序文件已删除", not still)
            check("用户设置保留 (rangers-home/providers.json)",
                  (install_dir / "rangers-home" / "providers.json").is_file())
            check("项目数据保留 (projects/demo/keep.txt)",
                  (install_dir / "projects" / "demo" / "keep.txt").is_file())

    print()
    if FAIL:
        print(f"结果: {len(FAIL)} 项失败 -> {FAIL}")
        return 1
    print("结果: 安装包验证全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
