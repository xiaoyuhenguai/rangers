"""APK 静态分析: 清单/组件/深链 + dex 字符串情报 (API/密钥) + 签名指纹。"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from collections import Counter
from pathlib import Path

from rangers.modules.mobile import axml, dex
from rangers.tools.secrets import scan_secrets

URL_RE = re.compile(r"https?://[A-Za-z0-9_.\-]+(?::\d{1,5})?(?:/[^\s\"'`<>{}\\]*)?")

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

# dex 字符串表里出现即视为信号的方法/类名 (JS 桥/WebView/加固)
SIGNAL_MARKERS = {
    "js-bridge": ("addJavascriptInterface",),
    "webview": ("loadUrl", "setJavaScriptEnabled", "WebView"),
    "root-detect": ("isDeviceRooted", "checkRoot", "su", "/system/bin/su"),
    "emulator-detect": ("isEmulator", "goldfish", "qemu_pipe"),
    "packer": ("360jiagu", "bangcle", "ijiami", "tencentprotect", "secneo",
               "mobimagic", "nqshield", "baiduprotect", "itsec"),
}

# 只标记的高危/敏感权限 (截取常见集)
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS", "android.permission.READ_CONTACTS",
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.CALL_PHONE",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.ACCESSIBILITY_SERVICE",
    "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.MANAGE_EXTERNAL_STORAGE",
}

ASSET_TEXT_EXTS = {".json", ".js", ".txt", ".html", ".xml", ".properties",
                   ".conf", ".cfg", ".yml", ".yaml", ".md"}


def _components_from_manifest(manifest: dict) -> list[dict]:
    out: list[dict] = []
    for tag in COMPONENT_TAGS:
        for el in axml.find_elements(manifest, tag):
            attrs = el.get("attrs") or {}
            filters = []
            for f in el.get("children") or []:
                if f.get("name") != "intent-filter":
                    continue
                actions = [(c.get("attrs") or {}).get("name", "")
                           for c in f.get("children") or []
                           if c.get("name") == "action"]
                categories = [(c.get("attrs") or {}).get("name", "")
                              for c in f.get("children") or []
                              if c.get("name") == "category"]
                datas = [(c.get("attrs") or {})
                         for c in f.get("children") or [] if c.get("name") == "data"]
                filters.append({"actions": actions, "categories": categories, "data": datas})
            exported_attr = attrs.get("exported")
            exported = (exported_attr == "true") if exported_attr is not None \
                else bool(filters)
            out.append({
                "type": tag, "name": attrs.get("name", ""),
                "exported": exported,
                "exported_explicit": exported_attr is not None,
                "permission": attrs.get("permission") or None,
                "intent_filters": filters,
            })
    return out


def _deep_links(components: list[dict]) -> list[dict]:
    links: list[dict] = []
    for c in components:
        for f in c["intent_filters"]:
            for d in f["data"]:
                scheme = d.get("scheme")
                if not scheme:
                    continue
                links.append({
                    "scheme": scheme, "host": d.get("host") or "",
                    "component": c["name"], "type": c["type"],
                    "is_app_link": scheme in ("http", "https"),
                })
    # 去重 (scheme+host+component)
    seen: set[tuple] = set()
    uniq: list[dict] = []
    for l in links:
        key = (l["scheme"], l["host"], l["component"])
        if key not in seen:
            seen.add(key)
            uniq.append(l)
    return uniq


def _urls_from_dex(strings: list[str]) -> list[dict]:
    hosts: dict[str, dict] = {}
    for s in strings:
        if "://" not in s:
            continue
        for m in URL_RE.finditer(s):
            host = m.group(0).split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            if not host or host in ("localhost", "127.0.0.1"):
                continue
            entry = hosts.setdefault(host, {"host": host, "sample": m.group(0)[:120],
                                            "count": 0})
            entry["count"] += 1
    return [hosts[h] for h in sorted(hosts, key=lambda x: -hosts[x]["count"])]


def _signals(strings: list[str]) -> dict[str, list[str]]:
    present = set(strings)
    out: dict[str, list[str]] = {}
    for label, markers in SIGNAL_MARKERS.items():
        hit = [m for m in markers if m in present]
        if hit and (label != "webview" or any(len(h) > 6 for h in hit)):
            out[label] = hit[:6]
    # root-detect 的 "su" 太短误报率高, 命中时也保留但换长标记佐证
    if "root-detect" in out and not any(len(h) > 4 for h in out["root-detect"]):
        del out["root-detect"]
    return out


def _signature(zf: zipfile.ZipFile) -> dict | None:
    for name in zf.namelist():
        if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
            blob = zf.read(name)
            cn = ""
            idx = blob.find(b"CN=")
            if idx >= 0:
                seg = blob[idx:idx + 120]
                cn = re.match(rb"CN=[^\x00-\x1f\"',]*", seg)
                cn = cn.group(0).decode("utf-8", "replace") if cn else ""
            return {
                "file": name,
                "sha256": hashlib.sha256(blob).hexdigest(),
                "subject_cn": cn,
            }
    return None


def analyze_apk(apk_path: Path, progress=None) -> dict:
    """APK 静态分析主入口 (全部内存内完成, 不解包落盘)。

    `progress(阶段名)` 可选: unpack → manifest → secrets → hosts, 供总览流水线显示。
    """
    apk_path = Path(apk_path)

    def step(stage: str) -> None:
        if progress is not None:
            try:
                progress(stage)
            except Exception:
                pass

    step("unpack")
    with zipfile.ZipFile(apk_path) as zf:
        names = zf.namelist()
        dex_names = sorted(n for n in names
                           if re.fullmatch(r"classes\d*\.dex", n))
        native = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))
        assets = [n for n in names
                  if (n.startswith("assets/") or n.startswith("res/raw"))
                  and Path(n).suffix.lower() in ASSET_TEXT_EXTS]

        # ---- manifest ----
        manifest: dict = {}
        try:
            manifest = axml.parse_axml(zf.read("AndroidManifest.xml"))
        except (KeyError, axml.AxmlError):
            pass
        m_attrs = manifest.get("attrs") or {}
        perms = sorted({(el.get("attrs") or {}).get("name", "")
                        for el in axml.find_elements(manifest, "uses-permission")
                        if (el.get("attrs") or {}).get("name")})
        app_els = axml.find_elements(manifest, "application")
        app = app_els[0].get("attrs") or {} if app_els else {}
        uses_sdk = axml.find_elements(manifest, "uses-sdk")
        sdk = uses_sdk[0].get("attrs") or {} if uses_sdk else {}

        components = _components_from_manifest(manifest)
        step("manifest")

        # ---- dex strings ----
        all_strings: list[str] = []
        for n in dex_names:
            all_strings.extend(dex.extract_strings(zf.read(n)))

        # ---- assets / res 文本 ----
        text_by_file: dict[str, str] = {}
        for n in assets:
            try:
                blob = zf.read(n)
            except (KeyError, zipfile.BadZipFile):
                continue
            if len(blob) > 500_000:
                continue
            text_by_file[n] = blob.decode("utf-8", "replace")
        asset_secrets = scan_secrets(text_by_file) if text_by_file else []
        dex_secrets = scan_secrets({"(dex)": "\n".join(
            s for s in all_strings if len(s) < 4000)}) if all_strings else []
        step("secrets")

        # ---- URL hosts (dex + assets) ----
        hosts = _urls_from_dex(all_strings)
        for n, text in text_by_file.items():
            for m in URL_RE.finditer(text):
                host = m.group(0).split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
                if host and host not in ("localhost", "127.0.0.1"):
                    e = next((h for h in hosts if h["host"] == host), None)
                    if e is None:
                        hosts.append({"host": host, "sample": m.group(0)[:120],
                                      "count": 1, "file": n})
                    else:
                        e["count"] += 1
        hosts.sort(key=lambda h: -h["count"])
        step("hosts")

        signature = _signature(zf)

    dangerous = [p for p in perms if p in DANGEROUS_PERMISSIONS]
    exported = [c for c in components if c["exported"] and c["name"]]
    return {
        "apk": str(apk_path),
        "package": m_attrs.get("package") or "",
        "version_name": m_attrs.get("versionName") or "",
        "min_sdk": sdk.get("minSdkVersion") or "",
        "target_sdk": sdk.get("targetSdkVersion") or "",
        "app": {
            "debuggable": app.get("debuggable") == "true",
            "allow_backup": app.get("allowBackup", "true") == "true",
            "cleartext_traffic": app.get("usesCleartextTraffic") == "true",
        },
        "permissions": perms,
        "dangerous_permissions": dangerous,
        "components": components,
        "exported_components": exported,
        "deep_links": _deep_links(components),
        "dex_files": dex_names,
        "string_count": len(all_strings),
        "api_hosts": hosts,
        "secrets": asset_secrets + dex_secrets,
        "signals": _signals(all_strings),
        "native_libs": native,
        "signature": signature,
    }


def write_report(out_dir: Path, name: str, result: dict) -> Path:
    """落盘 api.json / secrets.json / components.json / report.md。"""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "api.json").write_text(
        json.dumps(result["api_hosts"], ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "secrets.json").write_text(
        json.dumps(result["secrets"], ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "components.json").write_text(
        json.dumps({"components": result["components"],
                    "deep_links": result["deep_links"]},
                   ensure_ascii=False, indent=2), encoding="utf-8")

    app = result["app"]
    lines = [
        f"# APP 静态分析报告 — {name}",
        "",
        f"- 包名: {result['package'] or '?'}  版本: {result['version_name'] or '?'}"
        f"  (minSdk {result['min_sdk'] or '?'} / targetSdk {result['target_sdk'] or '?'})",
        f"- dex: {len(result['dex_files'])} 个, 字符串 {result['string_count']} 条; "
        f"native so: {len(result['native_libs'])}",
        f"- 组件: {len(result['components'])} 个, 其中导出 {len(result['exported_components'])}; "
        f"深链 {len(result['deep_links'])}",
        f"- 权限: {len(result['permissions'])} 项 (敏感 {len(result['dangerous_permissions'])})",
        f"- API 域名: {len(result['api_hosts'])}; 硬编码密钥: {len(result['secrets'])}",
        "",
        "## 风险信号",
        "",
        f"- debuggable: {'**是 (可调试, 高危)**' if app['debuggable'] else '否'}",
        f"- allowBackup: {'**是 (数据可备份提取)**' if app['allow_backup'] else '否'}",
        f"- 明文流量: {'**允许 (usesCleartextTraffic)**' if app['cleartext_traffic'] else '默认'}",
    ]
    if result["signals"]:
        lines.append(f"- 检测信号: {', '.join(result['signals'])}")
    sig = result["signature"]
    if sig:
        lines.append(f"- 签名: {sig['subject_cn'] or '(CN 未解析)'} sha256:{sig['sha256'][:16]}…")

    lines += ["", "## 导出组件", ""]
    if result["exported_components"]:
        lines += ["| 类型 | 组件 | 权限 |", "|---|---|---|"]
        for c in result["exported_components"][:40]:
            lines.append(f"| {c['type']} | {c['name']} | {c['permission'] or '-'} |")
    else:
        lines.append("(无显式/隐式导出组件)")

    lines += ["", "## 深链 (Deep Link / App Link)", ""]
    if result["deep_links"]:
        lines += ["| scheme | host | 组件 |", "|---|---|---|"]
        for d in result["deep_links"][:40]:
            tag = "AppLink" if d["is_app_link"] else "自定义"
            lines.append(f"| {d['scheme']} ({tag}) | {d['host'] or '*'} | {d['component']} |")
    else:
        lines.append("(未发现深链)")

    lines += ["", "## 敏感权限", ""]
    lines.append(", ".join(result["dangerous_permissions"]) or "(无)")

    lines += ["", "## API 域名清单", ""]
    if result["api_hosts"]:
        lines += ["| 域名 | 出现次数 | 样本 |", "|---|---|---|"]
        for a in result["api_hosts"][:30]:
            lines.append(f"| {a['host']} | {a['count']} | {a['sample'][:70]} |")
    else:
        lines.append("(未发现)")

    lines += ["", "## 硬编码密钥", ""]
    if result["secrets"]:
        lines += ["| 类型 | 值 (脱敏) | 出处 |", "|---|---|---|"]
        for s in result["secrets"][:30]:
            lines.append(f"| {s['label']} | {s['value']} | {s['file']} |")
    else:
        lines.append("(未发现)")

    lines += ["", "## 后续动作", "",
              "- 对 API 域名确认授权后: `rangers init https://<域名>` 开工作区测试。",
              "- 导出组件/深链是动态测试重点 (adb am start / deeplink 触发)。",
              "- 密钥逐个验证实际可用性 (演示包常含占位 key)。"]
    report = out_dir / "report.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    return report
