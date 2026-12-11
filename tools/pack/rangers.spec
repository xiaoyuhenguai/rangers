# -*- mode: python ; coding: utf-8 -*-
"""Rangers 打包规格 (PyInstaller)。用 `tools/pack/build_win.py` 调用, 不要直接跑。

产物布局 (onedir, 相对路径全在 exe 旁边):
    Rangers.exe          界面/CLI/自检三合一
    rangers-cli.exe      纯 CLI (带控制台, 方便脚本里调用)
    _internal/           Python 运行时 + 依赖 + rangers 包 + playwright 驱动(node.exe)
之后的资源 (browsers/ references/ data/ rangers.toml) 由 build_win.py 拷到 exe 旁边。
"""
import os
import sys

from PyInstaller.utils.hooks import collect_all, collect_data_files

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))     # noqa: F821 - 由 spec 注入
sys.path.insert(0, ROOT)

datas = []
binaries = []
hiddenimports = []

# 这些包靠 importlib/入口点动态加载, PyInstaller 静态分析看不全 → 整包收集
COLLECT_ALL = [
    "playwright",        # 含 driver/node.exe + browsers.json
    "webview",           # 含 webview/js/*.js (界面桥)
    "clr_loader",
    "pythonnet",         # pywebview 在 Windows 用 EdgeChromium 后端需要它
    "langgraph",
    "langgraph_checkpoint",
    "langgraph_prebuilt",
    "langchain_core",
    "langchain_openai",
    "langchain",
    "uvicorn",
]
for pkg in COLLECT_ALL:
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception as exc:                                  # pragma: no cover
        print(f"[spec] 跳过 {pkg}: {exc}")

# rangers 自带的非 .py 资源: 前端三件套 / schema.sql / favicon
datas += collect_data_files("rangers", excludes=["**/__pycache__/*"])
# 源码根部的只读资源也进包 (frozen 时若 exe 旁没有 references/, 用包内副本兜底)
for rel in ("references",):
    src = os.path.join(ROOT, rel)
    if os.path.isdir(src):
        datas.append((src, rel))

hiddenimports += [
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.loops.asyncio",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.protocols.websockets.websockets_impl",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
    "anyio._backends._asyncio",
    "tkinter",
    "tkinter.filedialog",
    "tkinter.constants",
    # wxapkg V1MM 解密用到的 pycryptodome 模块 (函数内导入, 显式点名更稳;
    # 不整包 collect_all, 否则会把自带测试套件 SelfTest 也拖进来)
    "Crypto.Cipher.AES",
    "Crypto.Util.Padding",
    "Crypto.Protocol.KDF",
    "rangers.desktop.selftest",
]

excludes = [
    "pytest", "_pytest", "py", "IPython", "jedi", "notebook", "jupyter",
    "sphinx", "docutils", "matplotlib", "pandas", "scipy", "numpy.random",
    "PyQt5", "PyQt6", "PySide2", "PySide6", "wx",
    "Crypto.SelfTest",                 # pycryptodome 自带的测试套件, 打包用不上
]

block_cipher = None
a = Analysis(                                                  # noqa: F821
    [os.path.join(ROOT, "tools", "pack", "entry.py")],
    pathex=[ROOT],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=excludes,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)           # noqa: F821

ICON = os.path.join(ROOT, "rangers", "desktop", "ui", "favicon.ico")
icon = ICON if os.path.isfile(ICON) else None

exe_gui = EXE(                                                 # noqa: F821
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="Rangers",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,                                             # 双击不弹黑框
    disable_windowed_traceback=False,
    icon=icon,
)
exe_cli = EXE(                                                 # noqa: F821
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="rangers-cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,                                              # 命令行用 (脚本/自动化)
    icon=icon,
)
coll = COLLECT(                                                # noqa: F821
    exe_gui, exe_cli, a.binaries, a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="Rangers",
)
