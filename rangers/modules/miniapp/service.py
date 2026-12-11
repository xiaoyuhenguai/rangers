"""miniapp 编排层: 缓存扫描 → 解包 → 分析 → 报告 (CLI / 桌面共用)。"""
from __future__ import annotations

import json
import re
from pathlib import Path

from rangers.modules.miniapp import analyze, wxapkg

APPID_RE = re.compile(r"\bwx[0-9a-f]{16}\b")

# PC 微信小程序包缓存位置 (4.x xwechat_files / 3.x WeChat Files)
_CACHE_PATTERNS = (
    # 微信 4.x (xwechat): 不同小版本下 applet 的位置不完全一样, 都试一遍
    "xwechat_files/applet/packages",
    "xwechat_files/applet",
    "xwechat_files/*/applet/packages",
    "xwechat_files/*/applet",
    "xwechat_files/radium/*/applet/packages",
    "xwechat_files/radium/*/applet",
    # 微信 3.x
    "WeChat Files/Applet/*/*",
    "WeChat Files/Applet",
)


def documents_dirs() -> list[Path]:
    """真实"文档"目录 —— Windows 上 Documents 经常被改到 D 盘。

    `Path.home()/"Documents"` 在文档重定向后指向的是一个空壳目录, 之前因此
    永远扫不到小程序包 (这台的微信文档实际在 D 盘)。
    """
    import os
    dirs: list[Path] = []
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as key:
                raw, _ = winreg.QueryValueEx(key, "Personal")
                if raw:
                    dirs.append(Path(os.path.expandvars(raw)))
        except OSError:
            pass
    dirs.append(Path.home() / "Documents")
    # 兜底: 其它盘上的 <盘>:\Users\<用户名>\Documents
    import string
    user = Path.home().name
    for letter in string.ascii_uppercase[3:]:
        candidate = Path(f"{letter}:/") / "Users" / user / "Documents"
        if candidate.is_dir():
            dirs.append(candidate)
    seen, out = set(), []
    for item in dirs:
        key = str(item).lower()
        if key not in seen and item.is_dir():
            seen.add(key)
            out.append(item)
    return out


def _appdata_dirs() -> list[Path]:
    """微信 4.x 把小程序包放在 %APPDATA%\\Tencent\\xwechat\\radium 下, 不在文档目录。"""
    import os
    out = []
    for key in ("APPDATA", "LOCALAPPDATA"):
        raw = os.environ.get(key)
        if raw and Path(raw).is_dir():
            out.append(Path(raw) / "Tencent")
    return out


def _cache_roots() -> list[Path]:
    roots: list[Path] = []
    for docs in documents_dirs():
        for pattern in _CACHE_PATTERNS:
            roots.extend(docs.glob(pattern))
        # 有的机器把 "WeChat Files" 直接放在文档根目录之外
        roots.extend(docs.glob("WeChat Files/Applet*"))
    # 微信 4.x (Weixin): %APPDATA%/Tencent/xwechat/radium/users/<hash>/applet/packages
    for tenant in _appdata_dirs():
        for base in ("xwechat", "WeChat", "Weixin"):
            for pattern in ("radium/users/*/applet/packages", "radium/users/*/applet"):
                roots.extend(tenant.glob(f"{base}/{pattern}"))
    # 去重, 避免同一目录被扫两遍
    seen, out = set(), []
    for item in roots:
        key = str(item).lower()
        if key not in seen and item.is_dir():
            seen.add(key)
            out.append(item)
    return out


def scan_cache(extra: Path | None = None) -> list[dict]:
    """扫描本机微信缓存里的小程序包 → [{path, size, mtime, appid, title}]。"""
    roots = _cache_roots()
    if extra is not None:
        roots.append(Path(extra))
    out: list[dict] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.is_dir():
            continue
        for p in root.rglob("*.wxapkg"):
            rp = p.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            m = APPID_RE.search(str(p))
            try:
                st = p.stat()
            except OSError:
                continue
            out.append({
                "path": str(p), "size": st.st_size, "mtime": int(st.st_mtime),
                "appid": m.group(0) if m else None,
                "title": peek_title(p),
            })
    return sorted(out, key=lambda x: -x["mtime"])


def peek_title(pkg: Path) -> str | None:
    """不解包读 app-config.json 里的标题 (ext.nick_name / 导航栏标题)。"""
    try:
        data, files = wxapkg.load_pkg(pkg)
    except Exception:
        return None
    for name in ("app-config.json", "app.json"):
        blob = wxapkg.read_entry(data, files, name)
        if not blob:
            continue
        try:
            cfg = json.loads(blob.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            continue
        ext = cfg.get("ext") or {}
        for cand in (ext.get("nick_name"),
                     (cfg.get("window") or {}).get("navigationBarTitleText"),
                     ((cfg.get("global") or {}).get("window") or {}).get("navigationBarTitleText")):
            if cand:
                return str(cand)
    return None


def run_package(pkg: Path, out_base: Path, name: str | None = None,
                progress=None) -> dict:
    """一步到位: 解包 → 分析 → 报告, 产物落 out_base/<名>/。

    `progress(阶段名)` 可选: 桌面端把它写成任务进度, 总览流水线就能按阶段点亮
    (unpack → apis → secrets → report)。
    """
    pkg = Path(pkg)
    stem = name or pkg.stem
    if stem in ("__APP__", "app") and pkg.parent.name:
        stem = pkg.parent.name  # 缓存包名固定 __APP__, 用上层目录 (appid/版本) 命名
    out_dir = Path(out_base) / stem
    unpack_dir = out_dir / "unpacked"
    unpack_dir.mkdir(parents=True, exist_ok=True)

    def step(stage: str) -> None:
        if progress is not None:
            try:
                progress(stage)
            except Exception:
                pass

    step("unpack")
    data, files = wxapkg.load_pkg(pkg)
    if not files:
        raise ValueError(f"{pkg} 解析不到任何文件 (非 wxapkg?)")
    written = wxapkg.extract_files(data, files, unpack_dir)
    step("apis")
    result = analyze.analyze_tree(unpack_dir, progress=progress)
    step("report")
    report = analyze.write_report(out_dir, stem, result)
    return {
        "name": stem,
        "source": str(pkg),
        "out_dir": str(out_dir),
        "unpack_dir": str(unpack_dir),
        "files": len(written),
        "report": str(report),
        **result,
    }


def _norm(text: str) -> str:
    return "".join(str(text or "").lower().split())


def _score(pkg: dict, query: str) -> int:
    """模糊匹配打分: 标题/AppID/路径 任一命中即可, 越像分越高。"""
    q = _norm(query)
    if not q:
        return 0
    title = _norm(pkg.get("title") or "")
    appid = _norm(pkg.get("appid") or "")
    path = _norm(pkg.get("path") or "")
    score = 0
    if title and title == q:
        score = 120
    elif title and q in title:
        score = 100
    elif title and title in q:
        score = 90
    elif appid and q in appid:
        score = 95
    elif q in path:
        score = 60
    else:
        tokens = [tok for tok in str(query).lower().split() if tok]
        if tokens and title:
            hits = sum(1 for tok in tokens if tok in title)
            if hits == len(tokens):
                score = 50 + 10 * hits
    return score


_TEXT_CACHE: dict[tuple[str, int], bytes] = {}


def search_content(query: str, extra=None, *, limit: int = 5) -> list[dict]:
    """名字读不出来时, 按包内容命中次数猜 (微信 4.x 的包里不带小程序名)。"""
    q = str(query or "").strip().lower().encode("utf-8")
    if len(q) < 2:
        return []
    out = []
    for pkg in scan_cache(Path(extra) if extra else None):
        path = Path(pkg["path"])
        if path.name != "__APP__.wxapkg":
            continue
        key = (str(path), int(pkg.get("mtime") or 0))
        data = _TEXT_CACHE.get(key)
        if data is None:
            try:
                data, _files = wxapkg.load_pkg(path)
            except Exception:
                continue
            _TEXT_CACHE[key] = data
        n = data.lower().count(q)
        if n:
            out.append({"count": n, "pkg": pkg})
    out.sort(key=lambda item: -item["count"])
    return out[:limit]


def resolve(query: str, extra=None) -> dict:
    """按"模糊名字"找包: 返回 {ok, path, pkg, candidates}。

    - 传的是路径且存在 → 直接用;
    - 否则扫微信缓存, 按标题/AppID/路径模糊匹配;
    - 有并列最高分 → 视为歧义, 把候选交回去让人选 (不要瞎猜)。
    """
    raw = str(query or "").strip().strip('"')
    if not raw:
        return {"ok": False, "reason": "empty", "candidates": []}
    direct = Path(raw)
    if raw.lower().endswith(".wxapkg") and direct.is_file():
        return {"ok": True, "path": str(direct), "pkg": {"path": str(direct), "title": None,
                                                         "appid": None, "size": direct.stat().st_size},
                "candidates": []}
    pkgs = scan_cache(Path(extra) if extra else None)
    scored = [( _score(pkg, raw), pkg) for pkg in pkgs]
    scored = [(s, pkg) for s, pkg in scored if s > 0]
    scored.sort(key=lambda pair: (-pair[0], -int(pair[1].get("mtime") or 0)))
    if not scored:
        # 名字读不出来 (4.x) → 退一步按内容命中猜; 只有明显领先才认
        content = search_content(raw, extra)
        if content:
            best, second = content[0]["count"], (content[1]["count"] if len(content) > 1 else 0)
            candidates = [{"title": item["pkg"].get("title"), "appid": item["pkg"].get("appid"),
                           "size": item["pkg"].get("size"), "path": item["pkg"].get("path"),
                           "mtime": item["pkg"].get("mtime"), "hits": item["count"]}
                          for item in content]
            if best >= 5 and best >= 2 * max(1, second):
                return {"ok": True, "path": content[0]["pkg"]["path"],
                        "pkg": content[0]["pkg"], "candidates": candidates,
                        "matched_by": "content", "scanned": len(pkgs)}
            return {"ok": False, "reason": "ambiguous", "candidates": candidates,
                    "matched_by": "content", "scanned": len(pkgs)}
        return {"ok": False, "reason": "not_found", "candidates": [],
                "scanned": len(pkgs)}
    best_score = scored[0][0]
    top = [pkg for score, pkg in scored if score == best_score]
    candidates = [{"title": pkg.get("title"), "appid": pkg.get("appid"),
                   "size": pkg.get("size"), "path": pkg.get("path"),
                   "mtime": pkg.get("mtime")} for _score_value, pkg in scored[:5]]
    if len(top) > 1:
        return {"ok": False, "reason": "ambiguous", "candidates": candidates,
                "scanned": len(pkgs)}
    return {"ok": True, "path": scored[0][1]["path"], "pkg": scored[0][1],
            "candidates": candidates, "scanned": len(pkgs)}


def roots_report() -> list[str]:
    """诊断用: 实际会扫描哪些目录 (给 `rangers miniapp roots` 和报错提示)。"""
    return [str(item) for item in _cache_roots()]


def describe(pkg_path) -> dict:
    """包里的"人认得出"的信息: 入口页 + tab 文案 (4.x 包里没有小程序名)。"""
    try:
        data, files = wxapkg.load_pkg(Path(pkg_path))
        blob = wxapkg.read_entry(data, files, "app-config.json") or b"{}"
        cfg = json.loads(blob.decode("utf-8", "replace"))
    except Exception:
        return {"entry": None, "tabs": []}
    entry = cfg.get("entryPagePath") or ((cfg.get("pages") or [None])[0])
    tabs = [t.get("text") for t in ((cfg.get("tabBar") or {}).get("list") or []) if t.get("text")]
    return {"entry": entry, "tabs": tabs[:4]}
