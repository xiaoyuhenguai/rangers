# -*- mode: python ; coding: utf-8 -*-
"""Rangers 单文件打包规格 (PyInstaller onefile)。用 `tools/pack/build_onefile.py` 调用。

产物:  dist-onefile/Rangers.exe —— 单个 exe 内含 Python 运行时、依赖、rangers 包
      (含前端资源)、references/ 与 data/。拷走这一个文件就能跑。

不内嵌的:
    browsers/  (chromium 约 150MB, 每次启动解压不现实): exe 旁边放 browsers/ 即用内置内核,
               否则走系统 %LOCALAPPDATA%\\ms-playwright (装了 playwright 的机器可复用)。

启动行为: onefile 会把内容解到 %TEMP%\\_MEIxxxx, 首次启动比 onedir 慢 (数秒~十几秒),
         退出后临时目录自动清理。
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
# 只读资源打进包内 (data_root()/resources_root() 在 exe 旁没有时回落到这里)
for rel in ("references", "data"):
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
    # wxapkg V1MM 解密用到的 pycryptodome 模块 (函数内导入, 显式点名更稳)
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

exe = EXE(                                                     # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Rangers",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,                                             # 双击不弹黑框; CLI 用法会 attach 父控制台
    disable_windowed_traceback=False,
    icon=icon,
)
