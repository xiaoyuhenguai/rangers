from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from rangers.core.paths import data_root

# 本地 vulnify 格式快照 = 可选离线加速; 不存在时自动走联网后端 (CIRCL + NVD) + 本地缓存。
# 落点由 [paths] data 决定 (默认 <项目根>/data, 相对路径 — 换机器/换盘不用改代码)。
VULNIFY_ROOT = data_root() / "vulnify"
CACHE_DB = data_root() / "cve-cache.sqlite"
CACHE_TTL_SECONDS = 7 * 24 * 3600
ONLINE_TIMEOUT = 15.0
NVD_COOLDOWN_SECONDS = 30.0
NVD_RETRY_DELAY = 0.8           # 网络层失败 (超时/连接) 后的单次重试等待
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CIRCL_URL = "https://cve.circl.lu/api/search/{vendor}/{product}"

# 公开 PoC 线索域名/关键字 (references 里命中即标记 public_poc)
POC_HINTS = ("exploit-db.com", "packetstormsecurity", "metasploit", "seebug.org",
             "github.com", "gitlab.com", "gitee.com", "exploit", "poc")

# 产品名 → CPE product token (NVD virtualMatchString 用)。CPE 里 product 是
# 下划线单 token, 且常与展示名不同 ("Apache HTTP Server" → http_server)。
CPE_PRODUCT_ALIASES = {
    "apache": "http_server",
    "apache http server": "http_server",
    "apache httpd": "http_server",
    "apache httpserver": "http_server",
    "http server": "http_server",
    "httpd": "http_server",
    "apache tomcat": "tomcat",
    "microsoft iis": "internet_information_services",
    "internet information services": "internet_information_services",
    "iis": "internet_information_services",
    "microsoft exchange": "exchange_server",
    "exchange server": "exchange_server",
    "nginx plus": "nginx",
    "postgres": "postgresql",
    "mssql": "sql_server",
    "microsoft sql server": "sql_server",
    "spring boot": "spring_boot",
    "spring framework": "spring_framework",
}

# CPE product token 的通用后缀词 — 展示名多词时优选 "末两词" 组合
CPE_GENERIC_TAILS = {"server", "services", "service", "gateway", "firewall", "manager",
                     "management", "console", "portal", "platform", "proxy", "cms", "oa"}


@dataclass
class CveHit:
    cve_id: str
    summary: str
    severity: str | None
    score: float | None
    public_poc: bool
    exploit_maturity: str | None


def find_vulnify_db(explicit: Path | str | None = None) -> Path | None:
    """本地 vulnify 格式快照 (可选加速). 不存在时返回 None — 调用方走联网后端。"""
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    if VULNIFY_ROOT.is_dir():
        for version_dir in sorted(VULNIFY_ROOT.iterdir(), reverse=True):
            db = version_dir / "vulnify.db"
            if db.is_file():
                return db
    return None


def _version_tuple(v: str | None) -> tuple | None:
    """版本 → 可比较元组; 元素统一为 (数字, 后缀) 对, 避免 int/str 混型比较崩溃。"""
    if not v or v in ("n/a", "*", "-"):
        return None
    parts = []
    for chunk in str(v).strip().lstrip("vV").replace("-", ".").split("."):
        if chunk.isdigit():
            parts.append((int(chunk), ""))
        elif chunk:
            parts.append((0, chunk))
    return tuple(parts) or None


def _in_range(version: str | None, row) -> bool:
    vt = _version_tuple(version)
    if vt is None:
        return True
    for bound, col, inclusive in (
        (row["start_including"], "si", True), (row["start_excluding"], "se", False),
        (row["end_including"], "ei", True), (row["end_excluding"], "ee", False),
    ):
        bt = _version_tuple(bound)
        if bt is None or bound in ("", "n/a"):
            continue
        if inclusive and col in ("si", "ei"):
            if (col == "si" and vt < bt) or (col == "ei" and vt > bt):
                return False
        elif col in ("se", "ee"):
            if (col == "se" and vt <= bt) or (col == "ee" and vt >= bt):
                return False
    return True


# ---------------------------------------------------------------- 版本/CPE 工具

def _criteria_version(criteria: str | None) -> str | None:
    """从 CPE 2.3 criteria 取 version 字段 (第 6 段); 通配 '*'-'-' 视为无信息。"""
    if not criteria:
        return None
    parts = str(criteria).split(":")
    if len(parts) < 6:
        return None
    ver = parts[5].strip()
    return ver if ver and ver not in ("*", "-") else None


def _criteria_product(criteria: str | None) -> str:
    parts = str(criteria or "").split(":")
    return parts[4].strip().lower() if len(parts) > 4 else ""


def _match_version_online(version: str | None, cpe_matches: list[dict],
                          product: str | None = None) -> bool:
    """NVD cpeMatch 版本判定。

    规则:
    - 有区间 (versionStart*/versionEnd*) → 按区间比较;
    - 无区间但 criteria 带精确版本 → **必须精确相等** (旧实现直接判 True, 是误报源);
    - criteria 版本为 '*'/'-' (全版本通配) 或整条无 cpeMatch → 视为命中;
    - 传 product 时优先只看该产品的 cpe 条目, 避免同 CVE 其它组件的区间干扰。
    """
    vt = _version_tuple(version)
    if vt is None or not cpe_matches:
        return True
    pool = cpe_matches
    if product:
        wanted = re.sub(r"[^a-z0-9]", "", str(product).lower())
        if wanted:
            narrowed = [m for m in cpe_matches
                        if wanted in re.sub(r"[^a-z0-9]", "", str(m.get("criteria", "")).lower())]
            if narrowed:
                pool = narrowed
    for m in pool:
        if not isinstance(m, dict) or not m.get("vulnerable", True):
            continue
        lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
        hi = m.get("versionEndIncluding") or m.get("versionEndExcluding")
        if not lo and not hi:
            cv = _criteria_version(m.get("criteria"))
            if cv is None:
                return True                     # 通配全版本
            if _version_tuple(cv) == vt:
                return True
            continue                            # 精确版本不匹配 → 换下一条
        ok = True
        lt, ht = _version_tuple(lo), _version_tuple(hi)
        if lt is not None:
            if m.get("versionStartIncluding") and vt < lt:
                ok = False
            if m.get("versionStartExcluding") and vt <= lt:
                ok = False
        if ht is not None and ok:
            if m.get("versionEndIncluding") and vt > ht:
                ok = False
            if m.get("versionEndExcluding") and vt >= ht:
                ok = False
        if ok:
            return True
    return False


def _cpe_product_candidates(name: str) -> list[str]:
    """产品展示名 → 候选 CPE product token (最多 2 个, 控制 NVD 无名额请求数)。"""
    n = (name or "").strip().lower()
    if not n:
        return []
    words = [w for w in re.split(r"[^a-z0-9]+", n) if w]
    cands: list[str] = []
    alias = CPE_PRODUCT_ALIASES.get(n)
    if alias:
        cands.append(alias)
    if words:
        if len(words) > 1:
            if words[-1] in CPE_GENERIC_TAILS:
                cands.append("_".join(words[-2:]))      # apache http server → http_server
            cands.append("_".join(words))               # next cloud → next_cloud
        cands.append(words[-1])
    return [c for c in dict.fromkeys(cands) if c][:2]


def _circl_tokens(name: str) -> list[str]:
    """CIRCL 检索 token (搜索引擎按 vendor/product 精确匹配, 需去分隔符)。"""
    words = [w for w in re.split(r"[^a-z0-9]+", (name or "").strip().lower()) if w]
    cands = ["".join(words)] if words else []
    if len(words) > 1:
        cands.append([w for w in words if w not in CPE_GENERIC_TAILS][-1] if
                     [w for w in words if w not in CPE_GENERIC_TAILS] else words[-1])
    return [c for c in dict.fromkeys(cands) if c][:2]


def _parse_affected_versions(versions: list[str], version: str | None) -> bool | None:
    """CVE5 affected.version 文本 → 该版本是否受影响 (True/False/None=无证据)。

    支持 "through 1.6.2" / "before 1.8.1" / "0.5.6 - 1.13.2" / "1.2.3" 等写法;
    无法解析的 (n/a, 空) 返回 None, 由调用方决定宽松或严格。
    """
    vt = _version_tuple(version)
    if vt is None:
        return None
    verdict: bool | None = None
    for raw in versions or []:
        s = str(raw or "").strip().lower()
        if not s or s in ("n/a", "*", "-", "all", "unknown", "unspecified"):
            continue
        m = re.match(r"^(through|up to|until|before|<|<=)\s*v?([0-9][^\s,;]*)", s)
        if m:
            bound = _version_tuple(m.group(2))
            if bound is None:
                continue
            if m.group(1) in ("before", "<"):
                verdict = True if vt < bound else False
            elif m.group(1) == "<=":
                verdict = True if vt <= bound else False
            else:
                verdict = True if vt <= bound else False
            if verdict:
                return True
            continue
        m = re.match(r"^v?([0-9][^\s,;]*)\s*(?:-|–|—|to)\s*v?([0-9][^\s,;]*)", s)
        if m:
            lo, hi = _version_tuple(m.group(1)), _version_tuple(m.group(2))
            if lo is None or hi is None:
                continue
            verdict = lo <= vt <= hi
            if verdict:
                return True
            continue
        m = re.match(r"^v?([0-9][^\s,;]*)$", s)
        if m:
            exact = _version_tuple(m.group(1))
            if exact is None:
                continue
            verdict = vt == exact
            if verdict:
                return True
    return verdict


# ---------------------------------------------------------------- 本地库后端

class _LocalBackend:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        self.db.row_factory = sqlite3.Row

    def close(self) -> None:
        self.db.close()

    def _rows_to_hits(self, cve_ids: list[str]) -> list[CveHit]:
        if not cve_ids:
            return []
        placeholders = ",".join("?" * len(cve_ids))
        cvss = {
            r["cve_id"]: r for r in self.db.execute(
                f"SELECT cve_id, score, severity FROM cvss WHERE cve_id IN ({placeholders}) "
                "AND version='3.1'", cve_ids,
            ).fetchall()
        }
        expl = {
            r["cve_id"]: r for r in self.db.execute(
                f"SELECT cve_id, public_poc, maturity FROM exploit WHERE cve_id IN ({placeholders})",
                cve_ids,
            ).fetchall()
        }
        hits = []
        for cid in cve_ids:
            row = self.db.execute(
                "SELECT cve_id, summary FROM cve WHERE cve_id=?", (cid,)
            ).fetchone()
            if row is None:
                continue
            c = cvss.get(cid)
            e = expl.get(cid)
            hits.append(CveHit(
                cve_id=cid, summary=(row["summary"] or "")[:300],
                severity=c["severity"] if c else None,
                score=c["score"] if c else None,
                public_poc=bool(e["public_poc"]) if e else False,
                exploit_maturity=e["maturity"] if e else None,
            ))
        hits.sort(key=lambda h: (h.score or 0), reverse=True)
        return hits

    def search_text(self, query: str, limit: int = 20) -> list[CveHit]:
        sanitized = " ".join(f'"{tok}"' for tok in query.split() if tok)
        if not sanitized:
            return []
        try:
            rows = self.db.execute(
                "SELECT cve_id FROM cve_fts WHERE cve_fts MATCH ? LIMIT ?",
                (sanitized, limit),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
        return self._rows_to_hits([r["cve_id"] for r in rows])

    def analyze_product(self, product_name: str, version: str | None = None,
                        limit: int = 50) -> list[CveHit]:
        name = product_name.strip().lower()
        products = self.db.execute(
            "SELECT product_id FROM product WHERE LOWER(name) LIKE ?", (f"%{name}%",)
        ).fetchall()[:20]
        if not products:
            return []
        pids = [p["product_id"] for p in products]
        placeholders = ",".join("?" * len(pids))
        affected = self.db.execute(
            f"SELECT id, cve_id FROM affected_product WHERE product_id IN ({placeholders})",
            pids,
        ).fetchall()
        cve_ids: set[str] = set()
        ap_by_cve: dict[str, int] = {}
        for ap in affected:
            ap_by_cve[ap["cve_id"]] = ap["id"]
        ap_ids = list(ap_by_cve.values())
        if ap_ids and version:
            ph = ",".join("?" * len(ap_ids))
            ok_ap = set()
            for vr in self.db.execute(
                f"SELECT affected_product_id, start_including, start_excluding,"
                f" end_including, end_excluding FROM version_range WHERE affected_product_id IN ({ph})",
                ap_ids,
            ).fetchall():
                if _in_range(version, vr):
                    ok_ap.add(vr["affected_product_id"])
            cve_ids = {cid for cid, aid in ap_by_cve.items() if aid in ok_ap}
        else:
            cve_ids = set(ap_by_cve.keys())
        return self._rows_to_hits(list(cve_ids)[:limit])


# ---------------------------------------------------------------- 联网后端

class _OnlineBackend:
    """CIRCL + NVD 公开 API (无需 key), 结果落本地缓存表, 离线/限速时读缓存。

    产品查询走 NVD 结构化 CPE 检索 (`virtualMatchString=cpe:2.3:a:*:<product>[:<ver>]`),
    由 NVD 服务端按 cpeMatch 版本区间过滤, 比关键词检索精确; 关键词与 CIRCL 作为
    回落/补充 (中文产品名进不了 CPE, NVD 无名额时靠 CIRCL 给线索)。
    """

    def __init__(self, proxy: str | None = None, cache_path: Path | None = None):
        self.proxy = proxy
        self.cache_path = Path(cache_path or CACHE_DB)
        self._cache_ready = False
        self._nvd_cooldown_until = 0.0
        self._nvd_answered = False      # 本轮 NVD 是否拿到过 200 (决定缓存与 CIRCL 取舍)
        self._nvd_transient = False     # 本轮是否遇到网络层失败 (超时/连接)
        self._nvd_limited = False       # 本轮是否被 NVD 限速 (403/429) 或正处于冷却
        self._circl_answered = False

    def close(self) -> None:
        """无长连接, 保留与 _LocalBackend 一致的接口。"""

    # ---- 缓存 ----
    def _cache(self) -> sqlite3.Connection | None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            db = sqlite3.connect(str(self.cache_path))
            if not self._cache_ready:
                db.execute("CREATE TABLE IF NOT EXISTS cve_cache ("
                           "key TEXT PRIMARY KEY, payload TEXT NOT NULL, fetched_at REAL NOT NULL)")
                db.commit()
                self._cache_ready = True
            return db
        except Exception:
            return None

    def _cache_get(self, key: str) -> list[dict] | None:
        db = self._cache()
        if db is None:
            return None
        try:
            row = db.execute("SELECT payload, fetched_at FROM cve_cache WHERE key=?",
                             (key,)).fetchone()
            if row and time.time() - float(row[1]) < CACHE_TTL_SECONDS:
                payload = json.loads(row[0])
                if isinstance(payload, list):
                    return payload
        except Exception:
            return None
        finally:
            db.close()
        return None

    def _cache_put(self, key: str, rows: list[dict]) -> None:
        db = self._cache()
        if db is None:
            return
        try:
            db.execute("INSERT OR REPLACE INTO cve_cache VALUES (?,?,?)",
                       (key, json.dumps(rows, ensure_ascii=False), time.time()))
            db.commit()
        except Exception:
            pass
        finally:
            db.close()

    def _client(self):
        import httpx
        return httpx.Client(proxy=self.proxy or None, verify=False, timeout=ONLINE_TIMEOUT,
                            follow_redirects=True,
                            headers={"user-agent": "rangers/0.1",
                                     "accept": "application/json"})

    def _get_json(self, url: str, params: dict | None = None) -> tuple[object | None, int]:
        """GET → (json, status). 网络异常/非 JSON 时 json=None, status=0。"""
        try:
            with self._client() as c:
                resp = c.get(url, params=params) if params else c.get(url)
        except Exception:
            return None, 0
        if resp.status_code != 200:
            return None, resp.status_code
        try:
            return resp.json(), 200
        except Exception:
            return None, resp.status_code

    # ---- NVD ----
    def _nvd_query(self, **params) -> dict | None:
        """单次 NVD 查询。

        网络层失败 (超时/连接) 重试一次 — 不重试会因一次抖动退化成"无命中"(假阴性);
        403/429 (无名额限速) 触发冷却并记 _nvd_limited, 由 CIRCL/缓存接管。
        """
        if time.time() < self._nvd_cooldown_until:
            self._nvd_limited = True
            return None
        data, status = self._get_json(NVD_URL, params or None)
        if status == 0:
            time.sleep(NVD_RETRY_DELAY)
            data, status = self._get_json(NVD_URL, params or None)
        if status == 0:
            self._nvd_transient = True
            return None
        if status in (403, 429):
            self._nvd_cooldown_until = time.time() + NVD_COOLDOWN_SECONDS
            self._nvd_limited = True
            return None
        if not isinstance(data, dict):
            return None
        self._nvd_answered = True
        return data

    def _nvd_rows(self, data: dict, limit: int, version: str | None = None,
                  product: str | None = None) -> list[dict]:
        rows = []
        for v in (data.get("vulnerabilities") or [])[:limit]:
            cve = (v or {}).get("cve") or {}
            cid = str(cve.get("id") or "")
            if not cid:
                continue
            desc = next((d.get("value") for d in (cve.get("descriptions") or [])
                         if d.get("lang") == "en"), "") or ""
            score, sev = _nvd_cvss(cve)
            refs = " ".join(str(r.get("url") or "") for r in (cve.get("references") or []))
            cpe_matches = _iter_cpe_matches(cve)
            rows.append({
                "cve_id": cid,
                "summary": str(desc)[:300],
                "severity": sev,
                "score": score,
                "public_poc": _has_poc_hint(refs) or bool(cve.get("cisaExploitAdd")),
                "matches_version": _match_version_online(version, cpe_matches, product),
            })
        return rows

    def _nvd_cpe_search(self, name: str, version: str | None, limit: int) -> list[dict]:
        """NVD 结构化检索: CPE 产品 (可选带版本), 服务端按 cpeMatch 区间过滤。"""
        for token in _cpe_product_candidates(name):
            cpe = f"cpe:2.3:a:*:{token}" + (f":{version}" if version else "")
            data = self._nvd_query(virtualMatchString=cpe,
                                   resultsPerPage=max(1, min(limit, 50)))
            if data is None:
                return []           # 限速/失败 → 交给 CIRCL 与关键词回落
            rows = self._nvd_rows(data, limit, version, product=token)
            if rows:
                return rows
        return []

    def _nvd_keyword_search(self, query: str, limit: int,
                            version: str | None = None) -> list[dict]:
        data = self._nvd_query(keywordSearch=query, resultsPerPage=max(1, min(limit, 50)))
        if data is None:
            return []
        return self._nvd_rows(data, limit, version)

    # ---- CIRCL ----
    def _circl_get(self, product: str, limit: int) -> list[dict]:
        """CIRCL 产品检索 (2024 起返回 {results:{cvelistv5,nvd}} 嵌套格式, 兼容旧扁平 list)。"""
        for token in _circl_tokens(product):
            data, _status = self._get_json(CIRCL_URL.format(vendor=token, product=token))
            if data is None:
                return []
            self._circl_answered = True
            rows = _parse_circl_payload(data, limit)
            if rows:
                return rows
        return []

    def _reset_call_state(self) -> None:
        self._nvd_answered = False
        self._nvd_transient = False
        self._nvd_limited = False
        self._circl_answered = False

    def _should_cache(self, rows: list[dict]) -> bool:
        """空结果只有在"服务端明确应答且本轮无抖动/限速"时才落缓存。

        否则一次超时就会被记成 7 天 TTL 的"无 CVE", 比慢一点严重得多。
        """
        if rows:
            return True
        return (self._nvd_answered or self._circl_answered) and not (
            self._nvd_transient or self._nvd_limited)

    # ---- 对外 ----
    def analyze_product(self, product_name: str, version: str | None = None,
                        limit: int = 50) -> list[CveHit]:
        name = (product_name or "").strip()
        if not name:
            return []
        key = f"product:{name.lower()}:{version or ''}:{limit}"
        rows = self._cache_get(key)
        if rows is not None:
            return _rows_to_hits(rows)
        self._reset_call_state()
        rows = self._product_rows(name, version, limit)
        if self._should_cache(rows):
            self._cache_put(key, rows)
        return _rows_to_hits(rows)

    def _product_rows(self, name: str, version: str | None, limit: int) -> list[dict]:
        rows = self._nvd_cpe_search(name, version, limit)          # 1) 结构化 CPE (最准)
        if not rows:
            rows = self._nvd_keyword_search(name, limit, version)   # 2) 关键词回落
        nvd_ok = self._nvd_answered or bool(rows)
        known = {r["cve_id"] for r in rows}
        for r in self._circl_get(name, limit):                     # 3) CIRCL 补充
            if r["cve_id"] in known:
                continue
            verdict = _parse_affected_versions(r.get("affected_versions") or [], version)
            if version:
                if verdict is False:
                    continue            # 版本证据明确排除
                if verdict is None and nvd_ok:
                    continue            # NVD 已给权威结果时, 不掺入无版本依据的条目
            rows.append(r)
            known.add(r["cve_id"])
        return [r for r in rows if r.get("matches_version", True)][:limit]

    def search_text(self, query: str, limit: int = 20) -> list[CveHit]:
        q = (query or "").strip()
        if not q:
            return []
        key = f"text:{q.lower()}:{limit}"
        rows = self._cache_get(key)
        if rows is not None:
            return _rows_to_hits(rows)
        self._reset_call_state()
        rows = self._nvd_keyword_search(q, limit)
        if not rows:
            rows = self._circl_get(q, limit)      # CIRCL 无全文检索: 按首词粗召回
        if self._should_cache(rows):
            self._cache_put(key, rows)
        return _rows_to_hits(rows)


# ---------------------------------------------------------------- 解析/判定工具

def _iter_cpe_matches(cve: dict) -> list[dict]:
    matches: list[dict] = []
    for cfg in (cve.get("configurations") or []):
        for node in (cfg.get("nodes") or []):
            matches.extend(node.get("cpeMatch") or [])
    return matches


def _severity_of(score) -> str | None:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9:
        return "CRITICAL"
    if s >= 7:
        return "HIGH"
    if s >= 4:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return None


def _nvd_cvss(cve: dict) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = cve.get("metrics") or {}
        entries = metrics.get(key) or []
        for e in entries:
            data = (e.get("cvssData") or {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or e.get("baseSeverity")
            if score is not None:
                return float(score), (sev or _severity_of(score))
    return None, None


def _cvss_from_metrics(metrics: list) -> tuple[float | None, str | None]:
    """CVE5 (cvelistv5) metrics → (score, severity)。键名带下划线: cvssV3_1 / cvssV4_0。"""
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0", "cvssV2"):
        for m in metrics or []:
            if not isinstance(m, dict):
                continue
            data = m.get(key)
            if not isinstance(data, dict) or data.get("baseScore") is None:
                continue
            try:
                score = float(data["baseScore"])
            except (TypeError, ValueError):
                continue
            sev = data.get("baseSeverity") or _severity_of(score)
            return score, (str(sev).upper() if sev else None)
    return None, None


def _parse_circl_pair(pair) -> dict | None:
    """CIRCL 新格式单条: [cve_id, cve5 文档] → 统一行 dict。"""
    if not isinstance(pair, (list, tuple)) or len(pair) < 2:
        return None
    raw_id, body = pair[0], pair[1]
    if not isinstance(body, dict):
        return None
    meta = body.get("cveMetadata") if isinstance(body.get("cveMetadata"), dict) else {}
    cid = str(meta.get("cveId") or raw_id or "").upper()
    if not cid.startswith("CVE-"):
        return None
    containers = body.get("containers") if isinstance(body.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    summary = next((str(d.get("value") or "") for d in (cna.get("descriptions") or [])
                    if isinstance(d, dict) and d.get("lang") == "en"), "")
    refs: list[str] = []
    metrics: list = []
    affected_versions: list[str] = []
    blocks = [cna] + [a for a in (containers.get("adp") or []) if isinstance(a, dict)]
    for block in blocks:
        for r in (block.get("references") or []):
            if isinstance(r, dict) and r.get("url"):
                refs.append(str(r["url"]))
        metrics.extend(block.get("metrics") or [])
    for aff in (cna.get("affected") or []):
        if not isinstance(aff, dict):
            continue
        for v in (aff.get("versions") or []):
            if not isinstance(v, dict):
                continue
            status = str(v.get("status") or "affected").lower()
            if status != "affected":
                continue
            if v.get("version"):
                affected_versions.append(str(v["version"]))
            else:
                lo = v.get("versionStartIncluding") or v.get("versionStartExcluding")
                hi = v.get("versionEndIncluding") or v.get("versionEndExcluding")
                if lo or hi:
                    affected_versions.append(f"{lo or ''} - {hi or ''}")
    score, sev = _cvss_from_metrics(metrics)
    return {
        "cve_id": cid,
        "summary": summary[:300],
        "severity": sev,
        "score": score,
        "public_poc": _has_poc_hint(" ".join(dict.fromkeys(refs))),
        "matches_version": True,
        "affected_versions": affected_versions,
    }


def _parse_circl_payload(data, limit: int) -> list[dict]:
    """CIRCL 响应 → 行列表。新格式 {results:{cvelistv5,nvd}} 与旧扁平 list 都支持。"""
    entries: list[dict] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("id") or "").upper()
            if not cid.startswith("CVE-"):
                continue
            refs = " ".join(str(r) for r in (item.get("references") or []))
            cvss = item.get("cvss") or 0
            try:
                score = float(cvss) if cvss else None
            except (TypeError, ValueError):
                score = None
            entries.append({
                "cve_id": cid,
                "summary": str(item.get("summary") or "")[:300],
                "severity": _severity_of(score),
                "score": score,
                "public_poc": _has_poc_hint(refs),
                "matches_version": True,
                "affected_versions": [],
            })
    elif isinstance(data, dict):
        results = data.get("results")
        if not isinstance(results, dict):
            return []
        for bucket in ("cvelistv5", "nvd"):
            for pair in (results.get(bucket) or []):
                row = _parse_circl_pair(pair)
                if row:
                    entries.append(row)
    seen: dict[str, dict] = {}
    for row in entries:
        seen.setdefault(row["cve_id"], row)     # 两个 bucket 常重复
    return list(seen.values())[:max(limit * 2, 40)]


def _has_poc_hint(refs: str) -> bool:
    low = refs.lower()
    if "exploit-db.com" in low or "packetstormsecurity" in low:
        return True
    if "metasploit" in low or "seebug.org" in low:
        return True
    # github/gitlab 上的 exploit/poc 仓库
    return bool(re.search(r"(github|gitlab|gitee)\.com/\S*(exploit|poc)", low))
    # 注: 仅命中域名不算, 需带 exploit/poc 语义, 降低误报


def _rows_to_hits(rows: list[dict]) -> list[CveHit]:
    hits = [CveHit(cve_id=r.get("cve_id") or "", summary=r.get("summary") or "",
                   severity=r.get("severity"), score=r.get("score"),
                   public_poc=bool(r.get("public_poc")),
                   exploit_maturity=r.get("exploit_maturity"))
            for r in rows if r.get("cve_id")]
    hits.sort(key=lambda h: (h.score or 0), reverse=True)
    return hits


class CveDb:
    """CVE 查询统一入口。

    本地 vulnify 格式快照存在时优先 (离线加速); 否则走联网后端 (CIRCL + NVD) 并把
    结果缓存到 data/cve-cache.sqlite, 断网/限速时回落到缓存。构造与 analyze_product /
    search_text 契约保持不变。
    """

    def __init__(self, db_path: Path | str | None = None, *, proxy: str | None = None,
                 cache_path: Path | str | None = None):
        local = find_vulnify_db(db_path)
        if local is not None:
            self.backend = _LocalBackend(local)
            self.mode = "local"
        else:
            if proxy is None:
                try:
                    from rangers.config import load_config
                    proxy = load_config().proxy.outbound
                except Exception:
                    proxy = None
            self.backend = _OnlineBackend(proxy=proxy, cache_path=cache_path)
            self.mode = "online"

    def close(self) -> None:
        try:
            self.backend.close()
        except Exception:
            pass

    def analyze_product(self, product_name: str, version: str | None = None,
                        limit: int = 50) -> list[CveHit]:
        return self.backend.analyze_product(product_name, version, limit)

    def search_text(self, query: str, limit: int = 20) -> list[CveHit]:
        return self.backend.search_text(query, limit)
