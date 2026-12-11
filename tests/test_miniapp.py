"""miniapp 模块: wxapkg 解包 (明文/V1MM) + API/密钥提取 + 服务编排 + CLI。"""
import hashlib
import json
import struct
from pathlib import Path

from typer.testing import CliRunner

from rangers.modules.miniapp import service, wxapkg
from rangers.modules.miniapp.cli import app as miniapp_cli

FILLER_JS = "// " + "x" * 2400 + "\n"  # 让包体超过 1024+6, 覆盖 XOR tail 路径

FILES = {
    "app-config.json": json.dumps({
        "ext": {"nick_name": "测试小程序"},
        "pages": ["pages/index/index", "pages/log/log"],
        "window": {"navigationBarTitleText": "测试小程序"},
    }, ensure_ascii=False).encode(),
    "app.js": FILLER_JS.encode(),
    "pages/index/index.js": (
        'const BASE = "https://api.example.com/v1/user";\n'
        'const CDN = "https://res.wx.qq.com/static/a.js";\n'
        'const cfg = {accessKeyId: "LTAI5tEXAMPLEKEY12345678"};\n'
        'const amapKey = "0123456789abcdef0123456789abcdef";\n'
    ).encode(),
    "pages/log/log.js": b'Page({data:{url:"https://pay.example.cn/api/order"}});',
}


def build_wxapkg(files: dict[str, bytes]) -> bytes:
    """构造未加密 wxapkg (头 14B + 索引 + 文件体, offset 绝对定位)。"""
    idx_len = sum(4 + len(n.encode()) + 8 for n in files)
    index = b""
    pos = 14 + idx_len
    for name, blob in files.items():
        nb = name.encode()
        index += struct.pack(">I", len(nb)) + nb + struct.pack(">II", pos, len(blob))
        pos += len(blob)
    body = b"".join(files[n] for n in files)
    head = (bytes([0xBE]) + struct.pack(">II", idx_len, len(body))
            + bytes([0xED]) + struct.pack(">I", len(files)))
    return head + index + body


def encrypt_v1mm(plain: bytes) -> bytes:
    """encrypt 的逆运算, 构造 PC 微信 V1MM 加密包。"""
    from Crypto.Cipher import AES

    salt = b"V1MMWX"
    key = hashlib.pbkdf2_hmac("sha1", b"saltiest", salt, 1000, 16)
    xor_key = hashlib.pbkdf2_hmac("sha1", b"saltiest", salt, 1000, 255)
    head = plain[:1024]
    pad = (-len(head)) % 16
    enc_head = AES.new(key, AES.MODE_CBC, b"the iv: 16 bytes").encrypt(
        head + b"\x00" * pad)[:len(head)]
    tail = plain[1024:]
    body = bytes(b ^ xor_key[i % 255] for i, b in enumerate(tail))
    return salt + enc_head + body


def test_wxapkg_plain_roundtrip(tmp_path):
    pkg = build_wxapkg(FILES)
    p = tmp_path / "pkg.wxapkg"
    p.write_bytes(pkg)
    data, files = wxapkg.load_pkg(p)
    assert {f["name"] for f in files} == set(FILES)
    assert wxapkg.read_entry(data, files, "app-config.json") == FILES["app-config.json"]
    out = tmp_path / "unpacked"
    written = wxapkg.extract_files(data, files, out)
    assert len(written) == len(FILES)
    assert (out / "pages/index/index.js").read_bytes() == FILES["pages/index/index.js"]


def test_wxapkg_v1mm_roundtrip(tmp_path):
    pkg = encrypt_v1mm(build_wxapkg(FILES))
    assert wxapkg.is_encrypted(pkg)
    assert wxapkg.decrypt(pkg) == build_wxapkg(FILES)  # 加密可逆
    p = tmp_path / "enc.wxapkg"
    p.write_bytes(pkg)
    data, files = wxapkg.load_pkg(p)
    assert wxapkg.read_entry(data, files, "pages/log/log.js") == FILES["pages/log/log.js"]


def test_parse_index_rejects_garbage():
    import pytest

    with pytest.raises(ValueError):
        wxapkg.parse_index(b"\x00" * 64)


def test_zip_slip_entries_skipped(tmp_path):
    safe = build_wxapkg({"ok.js": b"ok"})
    evil = build_wxapkg({"../../evil.js": b"pwn"})
    for name, blob in (("ok.wxapkg", safe), ("evil.wxapkg", evil)):
        (tmp_path / name).write_bytes(blob)
    _, files = wxapkg.load_pkg(tmp_path / "evil.wxapkg")
    assert files == []  # .. 路径被丢弃
    _, files = wxapkg.load_pkg(tmp_path / "ok.wxapkg")
    assert [f["name"] for f in files] == ["ok.js"]


def test_analyze_tree_apis_and_secrets(tmp_path):
    p = tmp_path / "pkg.wxapkg"
    p.write_bytes(build_wxapkg(FILES))
    data, files = wxapkg.load_pkg(p)
    wxapkg.extract_files(data, files, tmp_path / "u")
    from rangers.modules.miniapp import analyze

    result = analyze.analyze_tree(tmp_path / "u")

    hosts = {a["host"] for a in result["apis"]}
    assert "api.example.com" in hosts
    assert "pay.example.cn" in hosts
    assert not any(h.endswith(".qq.com") for h in hosts)  # 官方域名被过滤
    assert result["pages_info"]["title"] == "测试小程序"
    assert len(result["pages_info"]["pages"]) == 2

    kinds = {s["kind"]: s for s in result["secrets"]}
    assert "aliyun-accesskey" in kinds
    assert kinds["aliyun-accesskey"]["value"].startswith("LTAI5t")
    assert "..." in kinds["aliyun-accesskey"]["value"]  # 已脱敏
    assert "amap-key" in kinds
    assert "named-key" in kinds


def test_service_run_package(tmp_path):
    pkg_dir = tmp_path / "wx1234567890abcdef"
    pkg_dir.mkdir()
    (pkg_dir / "__APP__.wxapkg").write_bytes(build_wxapkg(FILES))

    out_base = tmp_path / "miniapp-out"
    result = service.run_package(pkg_dir / "__APP__.wxapkg", out_base)
    # __APP__ → 用上层目录 (appid) 命名
    assert result["name"] == "wx1234567890abcdef"
    assert result["files"] == len(FILES)
    proj = out_base / "wx1234567890abcdef"
    assert (proj / "report.md").is_file()
    assert (proj / "api.json").is_file()
    assert (proj / "secrets.json").is_file()
    apis = json.loads((proj / "api.json").read_text(encoding="utf-8"))
    assert any(a["host"] == "api.example.com" for a in apis)
    report = (proj / "report.md").read_text(encoding="utf-8")
    assert "api.example.com" in report and "后续动作" in report


def test_service_run_package_progress(tmp_path):
    """progress 回调按流水线阶段回报 (桌面端总览据此点亮解包流程)。"""
    pkg_dir = tmp_path / "wx1234567890abcdef"
    pkg_dir.mkdir()
    (pkg_dir / "__APP__.wxapkg").write_bytes(build_wxapkg(FILES))

    seen: list[str] = []
    service.run_package(pkg_dir / "__APP__.wxapkg", tmp_path / "miniapp-out",
                        progress=seen.append)
    assert seen[0] == "unpack" and seen[-1] == "report"
    assert {"unpack", "apis", "secrets", "report"} <= set(seen)


def test_progress_callback_error_does_not_break(tmp_path):
    """进度回调抛异常不能拖垮解析 (进度只是显示, 不该影响产物)。"""
    pkg_dir = tmp_path / "wx1234567890abcdef"
    pkg_dir.mkdir()
    (pkg_dir / "__APP__.wxapkg").write_bytes(build_wxapkg(FILES))

    def boom(_stage):
        raise RuntimeError("进度回调炸了")

    result = service.run_package(pkg_dir / "__APP__.wxapkg", tmp_path / "out2",
                                 progress=boom)
    assert result["files"] == len(FILES)


def test_peek_title(tmp_path):
    p = tmp_path / "pkg.wxapkg"
    p.write_bytes(build_wxapkg(FILES))
    assert service.peek_title(p) == "测试小程序"


def test_cli_run_and_scan(tmp_path):
    runner = CliRunner()
    pkg_dir = tmp_path / "wx0123456789abcdef"
    pkg_dir.mkdir()
    (pkg_dir / "__APP__.wxapkg").write_bytes(build_wxapkg(FILES))

    r = runner.invoke(miniapp_cli,
                      ["run", str(pkg_dir / "__APP__.wxapkg"),
                       "--out", str(tmp_path / "m")])
    assert r.exit_code == 0, r.output
    assert "api.example.com" in r.output

    r2 = runner.invoke(miniapp_cli, ["scan", "--cache", str(pkg_dir)])
    assert r2.exit_code == 0, r2.output
    assert "wx0123456789abcdef" in r2.output  # appid 从路径识别


def test_module_mounted_on_main_cli():
    from rangers.modules import get, load_cli_groups

    spec = get("miniapp")
    assert spec is not None and spec.installed is True
    groups = {s.name for s, _ in load_cli_groups()}
    assert "miniapp" in groups

    import rangers.cli as cli_mod

    mounted = {g.name for g in cli_mod.app.registered_groups}
    assert "miniapp" in mounted


def build_wxapkg_v4(files: dict[str, bytes]) -> bytes:
    """微信 4.x 头部: BE + 4 字节保留 + index_len + body_len + ED + count。"""
    index = b""
    body = b""
    base = 18 + sum(4 + len(n.encode()) + 8 for n in files)
    for name, blob in files.items():
        raw = name.encode()
        index += struct.pack(">I", len(raw)) + raw
        index += struct.pack(">II", base + len(body), len(blob))
        body += blob
    return (bytes([0xBE]) + b"\x00" * 4 + struct.pack(">II", len(index), len(body))
            + bytes([0xED]) + struct.pack(">I", len(files)) + index + body)


def encrypt_v4(plain: bytes, appid: str) -> bytes:
    """4.x 加密: key=PBKDF2(appid, "saltiest", 1000, 32), 尾部单字节 XOR。"""
    from Crypto.Cipher import AES

    key = hashlib.pbkdf2_hmac("sha1", appid.encode(), b"saltiest", 1000, 32)
    head = plain[:1023] + b"\x00"
    enc_head = AES.new(key, AES.MODE_CBC, b"the iv: 16 bytes").encrypt(head)
    xor_key = ord(appid[-2])
    body = bytes(b ^ xor_key for b in plain[1023:])
    return b"V1MMWX" + enc_head + body


def test_wxapkg_v4_roundtrip(tmp_path):
    appid = "wx0123456789abcdef"
    plain = build_wxapkg_v4(FILES)
    pkg = encrypt_v4(plain, appid)
    assert pkg[:6] == b"V1MMWX"
    assert wxapkg.decrypt(pkg, appid) == plain

    p = tmp_path / "packages" / appid / "1" / "__APP__.wxapkg"
    p.parent.mkdir(parents=True)
    p.write_bytes(pkg)
    data, files = wxapkg.load_pkg(p)          # AppID 从路径里认
    assert {f["name"] for f in files} == {n.lstrip("/") for n in FILES}
    assert wxapkg.read_entry(data, files, "app-config.json") == FILES["app-config.json"]


def test_v4_wrong_appid_is_rejected(tmp_path):
    import pytest

    plain = build_wxapkg_v4(FILES)
    pkg = encrypt_v4(plain, "wx0123456789abcdef")
    with pytest.raises(ValueError):
        wxapkg.decrypt(pkg, "wxffffffffffffffff")
