"""mobile 模块: AXML 解析 + dex 字符串提取 + APK 分析 + 服务编排 + CLI。"""
import json
import struct
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from rangers.modules.mobile import axml, dex, service
from rangers.modules.mobile.cli import app as mobile_cli

# ---- 测试构建器: 造能被解析器读懂的二进制 AXML / dex ----


def _elem(name: str, attrs: dict | None = None, children: list | None = None) -> dict:
    return {"name": name, "attrs": attrs or {}, "children": children or []}


def build_axml(root: dict) -> bytes:
    """把 {name, attrs, children} 树序列化为 AXML (UTF-16 字符串池 + 元素块流)。"""
    strings: list[str] = []

    def intern(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    events: list[bytes] = []

    def walk(el: dict) -> None:
        name_idx = intern(el["name"])
        attrs: list[tuple] = []
        for k, v in (el.get("attrs") or {}).items():
            k_idx = intern(k)
            if isinstance(v, bool):
                attrs.append((k_idx, 0xFFFFFFFF, 0x12, 1 if v else 0))
            elif isinstance(v, int):
                attrs.append((k_idx, 0xFFFFFFFF, 0x10, v))
            else:
                v_idx = intern(str(v))
                attrs.append((k_idx, v_idx, 0x03, v_idx))
        body = struct.pack("<IIHHHHHH", 0xFFFFFFFF, name_idx, 20, 20,
                           len(attrs), 0, 0, 0)
        for k_idx, raw, vtype, vdata in attrs:
            body += struct.pack("<IIIHBBI", 0xFFFFFFFF, k_idx, raw, 8, 0, vtype, vdata)
        events.append(struct.pack("<HHIII", 0x0102, 16, 16 + len(body), 1,
                                  0xFFFFFFFF) + body)
        for child in el.get("children") or []:
            walk(child)
        events.append(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF,
                                  0xFFFFFFFF, name_idx))

    walk(root)

    pool_data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(pool_data))
        enc = s.encode("utf-16-le")
        pool_data += struct.pack("<H", len(enc) // 2) + enc
    strings_start = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, strings_start + len(pool_data),
                       len(strings), 0, 0, strings_start, 0)
    pool += b"".join(struct.pack("<I", o) for o in offsets) + bytes(pool_data)

    body = pool + b"".join(events)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def build_dex(strings: list[str]) -> bytes:
    """构造最小合法 dex (magic + string_ids 表 + MUTF-8 数据)。"""
    assert all(len(s) < 128 for s in strings)
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", header, 0x38, len(strings), 0x70)
    blob = bytearray()
    offsets = []
    for s in strings:
        offsets.append(0x70 + 4 * len(strings) + len(blob))
        blob.append(len(s))
        blob += s.encode("utf-8")
        blob.append(0)
    return bytes(header) + b"".join(struct.pack("<I", o) for o in offsets) + bytes(blob)


MANIFEST = _elem("manifest",
                 {"package": "com.example.rangers", "versionName": "1.2.3"}, [
    _elem("uses-sdk", {"minSdkVersion": 21, "targetSdkVersion": 33}),
    _elem("uses-permission", {"name": "android.permission.INTERNET"}),
    _elem("uses-permission", {"name": "android.permission.CAMERA"}),
    _elem("uses-permission", {"name": "android.permission.READ_SMS"}),
    _elem("application", {"debuggable": True, "allowBackup": True}, [
        _elem("activity",
              {"name": "com.example.rangers.MainActivity", "exported": True}, [
            _elem("intent-filter", {}, [
                _elem("action", {"name": "android.intent.action.MAIN"}),
                _elem("category", {"name": "android.intent.category.LAUNCHER"}),
            ]),
        ]),
        _elem("activity",
              {"name": "com.example.rangers.DeepActivity", "exported": True}, [
            _elem("intent-filter", {}, [
                _elem("action", {"name": "android.intent.action.VIEW"}),
                _elem("category", {"name": "android.intent.category.BROWSABLE"}),
                _elem("data", {"scheme": "rangersapp", "host": "open"}),
                _elem("data", {"scheme": "https", "host": "app.example.com"}),
            ]),
        ]),
        _elem("service",
              {"name": "com.example.rangers.PushService", "exported": False}),
        _elem("receiver", {"name": "com.example.rangers.BootReceiver"}, [
            _elem("intent-filter", {}, [
                _elem("action", {"name": "android.intent.action.BOOT_COMPLETED"}),
            ]),
        ]),
    ]),
])

DEX_STRINGS = [
    "https://api.example.com/v1/user",
    "https://api.example.com/v1/order",
    "https://cdn.example.cn/static/logo.png",
    "LTAI5tGAbCdEfGhIjKlMnO",
    "addJavascriptInterface",
    "loadUrl",
    "setJavaScriptEnabled",
    "isEmulator",
]

ASSETS = {
    "assets/config.properties":
        "api=https://asset-api.example.com/conf\n"
        "amap_key=0123456789abcdef0123456789abcdef\n",
    "res/raw/notice.txt": "see https://raw.example.com/notice\n",
}


def build_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_axml(MANIFEST))
        zf.writestr("classes.dex", build_dex(DEX_STRINGS))
        for name, text in ASSETS.items():
            zf.writestr(name, text)
        zf.writestr("META-INF/CERT.RSA", b"\x30\x82\x01\x0aCN=Test Signer\x00\x01")
        zf.writestr("lib/arm64-v8a/libtest.so", b"\x7fELF fake")
    return path


# ---- AXML ----

def test_axml_roundtrip():
    tree = axml.parse_axml(build_axml(MANIFEST))
    assert tree["name"] == "manifest"
    assert tree["attrs"]["package"] == "com.example.rangers"
    assert tree["attrs"]["versionName"] == "1.2.3"
    # 布尔 / int 类型值正确解码
    app = axml.find_elements(tree, "application")[0]
    assert app["attrs"]["debuggable"] == "true"
    assert app["attrs"]["allowBackup"] == "true"
    sdk = axml.find_elements(tree, "uses-sdk")[0]
    assert sdk["attrs"]["minSdkVersion"] == "21"
    # 嵌套 intent-filter → data
    deep = [a for a in axml.find_elements(tree, "activity")
            if a["attrs"]["name"].endswith("DeepActivity")][0]
    filters = deep["children"][0]["children"]
    datas = [c["attrs"] for c in filters if c["name"] == "data"]
    assert {"scheme": "rangersapp", "host": "open"} in datas


def test_axml_rejects_garbage():
    import pytest

    with pytest.raises(axml.AxmlError):
        axml.parse_axml(b"\x00" * 64)
    with pytest.raises(axml.AxmlError):
        axml.parse_axml(struct.pack("<HHI", 0x0003, 8, 8))  # 无元素


# ---- dex ----

def test_dex_strings_roundtrip():
    assert dex.extract_strings(build_dex(DEX_STRINGS)) == DEX_STRINGS
    assert dex.extract_strings(b"not a dex") == []
    assert dex.extract_strings(b"dex\n035\x00" + b"\x00" * 0x80) == []  # 非法表


# ---- analyze ----

def test_analyze_apk(tmp_path):
    from rangers.modules.mobile import analyze

    apk = build_apk(tmp_path / "test.apk")
    r = analyze.analyze_apk(apk)

    assert r["package"] == "com.example.rangers"
    assert r["version_name"] == "1.2.3"
    assert r["min_sdk"] == "21" and r["target_sdk"] == "33"
    assert r["app"] == {"debuggable": True, "allow_backup": True,
                        "cleartext_traffic": False}

    assert "android.permission.CAMERA" in r["dangerous_permissions"]
    assert "android.permission.READ_SMS" in r["dangerous_permissions"]
    assert "android.permission.INTERNET" not in r["dangerous_permissions"]

    comps = {c["name"]: c for c in r["components"]}
    assert len(r["components"]) == 4  # 2 activity + service + receiver
    assert comps["com.example.rangers.MainActivity"]["exported"] is True
    assert comps["com.example.rangers.PushService"]["exported"] is False
    # receiver 无 exported 属性但有 intent-filter → 隐式导出
    assert comps["com.example.rangers.BootReceiver"]["exported"] is True
    assert {c["name"] for c in r["exported_components"]} == {
        "com.example.rangers.MainActivity",
        "com.example.rangers.DeepActivity",
        "com.example.rangers.BootReceiver",
    }

    links = {(d["scheme"], d["host"]) for d in r["deep_links"]}
    assert ("rangersapp", "open") in links
    assert ("https", "app.example.com") in links
    app_links = [d for d in r["deep_links"] if d["is_app_link"]]
    assert app_links and app_links[0]["scheme"] == "https"

    hosts = {h["host"]: h["count"] for h in r["api_hosts"]}
    assert hosts["api.example.com"] == 2  # dex 里两条 URL
    assert "cdn.example.cn" in hosts      # dex
    assert "asset-api.example.com" in hosts  # assets 文本
    assert "raw.example.com" in hosts     # res/raw 文本

    kinds = {s["kind"] for s in r["secrets"]}
    assert "aliyun-accesskey" in kinds    # dex 字符串
    assert "amap-key" in kinds            # assets
    ali = [s for s in r["secrets"] if s["kind"] == "aliyun-accesskey"][0]
    assert ali["value"].startswith("LTAI5t") and "..." in ali["value"]  # 脱敏

    assert "js-bridge" in r["signals"] and "webview" in r["signals"]
    assert r["dex_files"] == ["classes.dex"]
    assert r["string_count"] == len(DEX_STRINGS)
    assert "lib/arm64-v8a/libtest.so" in r["native_libs"]
    assert r["signature"]["subject_cn"] == "CN=Test Signer"


def test_analyze_not_apk(tmp_path):
    import pytest

    from rangers.modules.mobile import analyze

    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"garbage")
    with pytest.raises(zipfile.BadZipFile):
        analyze.analyze_apk(bad)
    # 缺 manifest 的 zip → 空清单不崩
    empty = tmp_path / "empty.apk"
    with zipfile.ZipFile(empty, "w") as zf:
        zf.writestr("classes.dex", build_dex(["https://x.example.com/a"]))
    r = analyze.analyze_apk(empty)
    assert r["package"] == "" and r["components"] == []


# ---- service / report ----

def test_service_run_apk(tmp_path):
    apk = build_apk(tmp_path / "demo.apk")
    out = tmp_path / "mobile-out"
    result = service.run_apk(apk, out)
    assert result["name"] == "demo"
    proj = out / "demo"
    assert (proj / "report.md").is_file()
    api = json.loads((proj / "api.json").read_text(encoding="utf-8"))
    assert any(a["host"] == "api.example.com" for a in api)
    comps = json.loads((proj / "components.json").read_text(encoding="utf-8"))
    assert comps["deep_links"]
    report = (proj / "report.md").read_text(encoding="utf-8")
    assert "com.example.rangers" in report and "后续动作" in report
    assert "debuggable" in report


def test_service_run_apk_progress(tmp_path):
    """progress 回调按流水线阶段回报 (桌面前端总览据此点亮分析流程)。"""
    apk = build_apk(tmp_path / "demo.apk")
    seen: list[str] = []
    service.run_apk(apk, tmp_path / "mobile-out", progress=seen.append)
    assert seen[0] == "unpack" and seen[-1] == "report"
    assert {"unpack", "manifest", "secrets", "hosts", "report"} <= set(seen)
    # 顺序与注册的流程一致 (unpack → manifest → secrets → hosts → report)
    order = [s for i, s in enumerate(seen) if s not in seen[:i]]
    assert order == ["unpack", "manifest", "secrets", "hosts", "report"]


# ---- CLI ----

def test_cli_analyze(tmp_path):
    runner = CliRunner()
    apk = build_apk(tmp_path / "cli.apk")

    r = runner.invoke(mobile_cli, ["analyze", str(apk), "--out", str(tmp_path / "m")])
    assert r.exit_code == 0, r.output
    assert "com.example.rangers" in r.output
    assert "api.example.com" in r.output
    assert (tmp_path / "m" / "cli" / "report.md").is_file()

    # 非 APK → 退出码 1
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"garbage")
    r2 = runner.invoke(mobile_cli, ["analyze", str(bad)])
    assert r2.exit_code == 1


def test_module_mounted_on_main_cli():
    from rangers.modules import get, load_cli_groups

    spec = get("mobile")
    assert spec is not None and spec.installed is True
    groups = {s.name for s, _ in load_cli_groups()}
    assert "mobile" in groups

    import rangers.cli as cli_mod

    mounted = {g.name for g in cli_mod.app.registered_groups}
    assert "mobile" in mounted
