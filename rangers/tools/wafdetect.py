"""WAF 指纹与拦截判定 —— 纯函数 + 纯数据, 不联网、不读写文件。

为什么需要这个模块
------------------
仓库早期把 ``status == 403`` 直接当成"被 WAF 拦了"(见 ``rangers/agents/injection.py``
的 ``waf_hit`` 用法)。真实世界不成立: 大量 WAF 返回 **200 + 拦截页**、
**302 跳挑战页**、或干脆 **reset 连接**; 反过来也有 403 只是应用自身鉴权。
两种误判的代价都很高:

* 把"被拦"当成"没漏洞" → 该技术从此不再测 (漏报);
* 把应用 403 当成 WAF → 白折腾编码绕过 (白干)。

判定原则: 四类证据 + 负例短路
-----------------------------
1. **状态码谱** (403/406/419/429/501/503): 只是"疑似", 单独从不构成判定 ——
   不看码就下结论是本模块要消灭的旧行为, 只看码是它的另一个极端。
2. **响应头/cookie 指纹**: 分三档。厂商专属的"本次被拦/被挑战"头
   (如 ``cf-mitigated``、``x-amzn-waf-action``、``x-sucuri-block``) 计强证据;
   "只可能由 WAF/安全产品产生"的产品指纹 (``server: safedog``、``wzws*``、
   ``yunsuo*``、``x-mod-security-*``、``yundun/aliyungf`` ...) 计中证据 ——
   它与拦截状态码共现即可判定; 只说明"该厂商在链路上"的 CDN 通用指纹
   (``cf-ray``、``x-iinfo``、``acw_tc`` ...) 计弱证据, 单独不足以判拦截 ——
   CDN 上的正常页面同样带这些头, 这正是"应用 403 被误判成 WAF"的经典来源。
3. **正文特征**: 挑战页结构 (``Just a moment``/``__cf_chl``/``challenge-platform``、
   或 3xx 的 ``Location`` 指向 challenge 页) 计强证据; 厂商专属拦截文案
   (安全狗/云锁/ModSecurity/...) 与通用拦截文案 (``Request blocked``/
   ``您的请求存在异常``/``拦截``) 必须**带上下文** (拦截状态码 / 厂商指纹 /
   正文相对基线坍缩) 才计分, 否则只记 signal 不计分 —— 这是为了不让一篇讲 WAF
   的博客正文、或一个正常页面里的 ``forbidden`` 字样, 把目标判成 WAF。
4. **与基线的差异**: 状态码从 2xx/3xx 变成拦截码、正文相对基线坍缩 (<50%),
   各计 1 分。``elapsed_ms`` 只做佐证: 已有其它证据时才加分, **绝不允许**
   "仅仅变慢" 单独成判 (网络抖动、后端慢查询都会变慢)。

专门短路 (优先于任何打分)
-------------------------
* 正文是应用自身错误/鉴权结构 (JSON 错误体、SQL 报错、栈回溯、
  "请先登录/权限不足/unauthorized") 且**无厂商专属拦截指纹** → ``present=False``:
  应用自己的 403/500 不是 WAF (注意 500 + SQL 报错是**漏洞信号**, 不能当拦截吞掉);
* ``404/410`` 且无厂商专属指纹 → 资源不存在, 不是 WAF。

``retryable`` 语义
------------------
"这次结果是否值得换 payload 编码/语法重试": challenge / 403 拦截页 / 200 拦截页
→ True; 连接 reset 与 5xx 网关错误 → False (换了也到不了后端)。
``present=False`` 时一般不谈重试, 唯一例外是**歧义 403**: 只命中拦截码谱而毫无
其它证据时返回 ``present=False, confidence="low", retryable=True`` ——
既不误报 WAF, 也不让调用方把"测不出来"当"没漏洞"。

厂商指纹数据与 ``references/methodology/waf-bypass.md`` §1 的证据表对齐, 加规则只需
往下面的表里加一行, 不要写成一大串 if。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

__all__ = [
    "WafVerdict",
    "detect",
    "looks_like_block",
    "identify_vendor",
    "normalize_headers",
    "HEADER_SIGNATURES",
    "STRONG_HEADER_SIGNATURES",
    "WAF_PRODUCT_HEADER_SIGNATURES",
    "REDIRECT_CHALLENGE_SIGNATURES",
    "BODY_SIGNATURES",
    "BODY_CHALLENGE_SIGNATURES",
    "BODY_GENERIC_SIGNATURES",
    "APP_ERROR_SIGNATURES",
    "BLOCK_STATUS_CODES",
    "GATEWAY_STATUS_CODES",
    "NOT_FOUND_CODES",
    "REDIRECT_STATUS_CODES",
    "JS_CHALLENGE_HINTS",
    "JS_RELOAD_HINTS",
    "SLOW_MS",
    "BLOCK_SCORE_THRESHOLD",
]

# ---------------------------------------------------------------------------
# 阈值常量
# ---------------------------------------------------------------------------

#: 命中即"疑似拦截"的状态码谱。注意: 这些码单独只值 1 分, 到不了判定阈值。
BLOCK_STATUS_CODES: frozenset[int] = frozenset({403, 406, 419, 429, 501, 503})

#: 5xx 网关/后端错误: 是"链路坏了"而非"内容被拦", 换编码重试没有意义。
GATEWAY_STATUS_CODES: frozenset[int] = frozenset({500, 502, 504})

#: 资源不存在, 直接短路成"不是 WAF"。
NOT_FOUND_CODES: frozenset[int] = frozenset({404, 410})

#: 3xx 跳转码: 只有这些状态码下的 Location 才会被当作"跳去挑战页"。
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

#: 判定阈值: 总分达到且命中至少一个"拦截语义"证据才算 WAF (见模块 docstring)。
BLOCK_SCORE_THRESHOLD = 3

#: 耗时只作佐证: 明显偏慢的门槛 (ms), 且必须已有其它证据才加分。
SLOW_MS = 2500

#: 基线正文至少这么多字节, 才谈"坍缩"。
BASELINE_MIN_LEN = 200

#: 正文短于基线的这个比例即视为坍缩 (拦截页通常很短)。
COLLAPSE_RATIO = 0.5

# ---------------------------------------------------------------------------
# 指纹数据表
# ---------------------------------------------------------------------------

#: 厂商专属的"本次请求被拦/被挑战"响应头 —— 强证据, 直接计 3 分。
#: (头名, 值匹配串, 厂商); 头名以 "*" 结尾表示按前缀匹配; 值以 "=" 开头表示全等匹配,
#: 空串表示"只要该头存在"。
STRONG_HEADER_SIGNATURES: list[tuple[str, str, str]] = [
    ("cf-mitigated", "", "cloudflare"),            # 值 challenge/block, CF 明确告知被拦
    ("x-amzn-waf-action", "", "aws-waf"),
    ("x-sucuri-block", "", "sucuri"),
    ("x-waf-status", "", "tencent-waf"),
    ("x-safe-dog-block", "", "safedog"),
    ("x-blocked-by", "", "generic"),
]

#: 只说明"该厂商在这个链路上"的响应头/cookie —— 弱证据, 计 1 分, 不能单独成判。
HEADER_SIGNATURES: list[tuple[str, str, str]] = [
    # Cloudflare
    ("cf-ray", "", "cloudflare"),
    ("cf-cache-status", "", "cloudflare"),
    ("server", "cloudflare", "cloudflare"),
    ("set-cookie", "cf_chl", "cloudflare"),
    ("set-cookie", "cf_clearance", "cloudflare"),
    # Akamai
    ("x-akamai-*", "", "akamai"),
    ("server", "akamaighost", "akamai"),
    # AWS WAF / CloudFront
    ("x-amzn-waf-*", "", "aws-waf"),
    ("x-amz-waf-*", "", "aws-waf"),
    ("server", "awswaf", "aws-waf"),
    # Sucuri
    ("x-sucuri-id", "", "sucuri"),
    ("x-sucuri-cache", "", "sucuri"),
    ("server", "sucuri", "sucuri"),
    # Imperva / Incapsula
    ("x-iinfo", "", "imperva"),
    ("x-cdn", "", "imperva"),
    ("set-cookie", "incap_ses", "imperva"),
    ("set-cookie", "visid_incap", "imperva"),
    # ModSecurity
    ("x-mod-security-*", "", "modsecurity"),
    # F5 BIG-IP / Barracuda
    ("x-ts-*", "", "f5-bigip"),
    ("x-barracuda-*", "", "barracuda"),
    # 国内常见
    ("server", "safedog", "safedog"),
    ("x-powered-by", "safedog", "safedog"),
    ("set-cookie", "wzws", "safedog"),
    ("set-cookie", "safedog", "safedog"),
    ("server", "yunsuo", "yunsuo"),
    ("x-powered-by", "yunsuo", "yunsuo"),
    ("set-cookie", "yunsuo", "yunsuo"),
    ("set-cookie", "aliyungf", "aliyun-waf"),
    ("set-cookie", "acw_tc", "aliyun-waf"),         # 阿里 CDN/WAF 通用 cookie, 弱到只能算"存在"
    ("set-cookie", "yundun", "aliyun-waf"),
    ("server", "aliyun", "aliyun-waf"),
    ("server", "yunjiasu", "baidu-yunjiasu"),
    ("server", "wangzhan.360", "360"),
    ("set-cookie", "360wzws", "360"),
    ("x-whost", "", "360"),
    ("server", "=cw", "huawei-waf"),                # 华为云: server: CW (全等, 避免误杀含 cw 的值)
    ("set-cookie", "hwwafsesid", "huawei-waf"),
    ("server", "safeline", "safeline"),
]

#: 上表中"只可能由 WAF/安全产品产生"的指纹 —— 比 CDN 通用指纹 (cf-ray / acw_tc /
#: x-iinfo 这类正常页面也会带的) 强一档: 它与拦截状态码共现时足以定为拦截,
#: 而 CDN 通用指纹共现时还不够 (那正是把应用 403 误判成 WAF 的经典来源)。
WAF_PRODUCT_HEADER_SIGNATURES: list[tuple[str, str, str]] = [
    ("server", "safedog", "safedog"),
    ("x-powered-by", "safedog", "safedog"),
    ("set-cookie", "wzws", "safedog"),
    ("set-cookie", "safedog", "safedog"),
    ("server", "yunsuo", "yunsuo"),
    ("x-powered-by", "yunsuo", "yunsuo"),
    ("set-cookie", "yunsuo", "yunsuo"),
    ("x-mod-security-*", "", "modsecurity"),
    ("server", "safeline", "safeline"),
    ("set-cookie", "aliyungf", "aliyun-waf"),
    ("set-cookie", "yundun", "aliyun-waf"),
    ("set-cookie", "360wzws", "360"),
    ("server", "wangzhan.360", "360"),
    ("x-whost", "", "360"),
    ("set-cookie", "hwwafsesid", "huawei-waf"),
]

#: 3xx 跳转时的 Location 特征: WAF 常用 302 把请求踢到 challenge 页 (block_kind=challenge)。
REDIRECT_CHALLENGE_SIGNATURES: list[tuple[str, str, str]] = [
    (r"__cf_chl|cf-chl|challenge-platform|cdn-cgi/challenge", "cloudflare",
     "Location 指向 Cloudflare 挑战页"),
    (r"_incapsula_resource|incap_ses", "imperva", "Location 指向 Imperva 挑战资源"),
    (r"/challenge|/captcha|人机|验证码|verify\?", "generic", "Location 指向人机校验页"),
]

#: 厂商专属拦截页文案 —— 需上下文 (拦截状态码/挑战结构/基线坍缩) 才计 2 分。
BODY_SIGNATURES: list[tuple[str, str, str]] = [
    (r"安全狗|safedog", "safedog", "安全狗拦截页文案"),
    (r"云锁|yunsuo", "yunsuo", "云锁拦截页文案"),
    (r"知道创宇|创宇盾|yunaq|cdn\.yunaq", "知道创宇", "知道创宇/创宇盾文案"),
    (r"mod_security|modsecurity|\bnoyb\b", "modsecurity", "ModSecurity 拦截页 (NOYB)"),
    (r"dotdefender", "dotdefender", "dotDefender 文案"),
    (r"wangzhan\.360|360wzb|360网站卫士|360\s*网站卫士", "360", "360 网站卫士文案"),
    (r"aliyungf|alibaba\s*cloud\s*waf|阿里云\s*waf", "aliyun-waf", "阿里云 WAF 文案"),
    (r"awswaf|aws\s*waf", "aws-waf", "AWS WAF 文案"),
    (r"big-?ip|f5\s*networks", "f5-bigip", "F5 BIG-IP 文案"),
    (r"barracuda", "barracuda", "Barracuda 文案"),
    (r"chaitin|safeline", "safeline", "长亭 SafeLine 文案"),
    (r"hwwafs|huawei\s*waf|华为云\s*waf", "huawei-waf", "华为云 WAF 文案"),
    (r"sucuri", "sucuri", "Sucuri 文案"),
    (r"akamai", "akamai", "Akamai 文案"),
    (r"imperva|incapsula", "imperva", "Imperva 文案"),
]

#: 挑战页/人机校验结构。vendor != "generic" 的条目算强证据 (3 分, 无上下文要求);
#: "generic" 条目 (中文"人机验证"、英文 "verify you are human") 正常登录页也有,
#: 必须另有结构/厂商/状态码支持才算 2 分。
BODY_CHALLENGE_SIGNATURES: list[tuple[str, str, str]] = [
    (r"just a moment", "cloudflare", "Cloudflare 挑战页 'Just a moment...'"),
    (r"attention required", "cloudflare", "Cloudflare 'Attention Required!' 拦截页"),
    (r"__cf_chl|cf-chl-|challenge-platform|challenge-form", "cloudflare",
     "Cloudflare 挑战脚本/cookie 标记"),
    (r"_incapsula_resource", "imperva", "Imperva/Incapsula 挑战资源"),
    (r"checking your browser before accessing", "cloudflare", "Cloudflare 浏览器检查文案"),
    (r"verify you are human|checking your browser", "generic", "英文人机校验文案"),
    (r"人机验证|安全验证|正在验证|请稍候.*验证|浏览器检查", "generic", "中文人机校验/挑战页文案"),
]

#: 通用拦截页文案 —— 太常见, 必须带上下文才计 2 分 (防博客正文/正常页面误判)。
BODY_GENERIC_SIGNATURES: list[tuple[str, str, str]] = [
    (r"request blocked|your request has been blocked", "generic", "'Request blocked' 文案"),
    (r"access denied", "generic", "'Access denied' 文案"),
    (r"the requested url was rejected", "generic", "'The requested URL was rejected' 文案"),
    (r"forbidden by (?:a )?(?:security|waf|web application firewall)", "generic",
     "'forbidden by ...' 拦截文案"),
    (r"blocked by (?:the )?(?:web application firewall|waf|security policy|administrator|"
     r"security|cloud|server)", "generic", "'blocked by ...' 拦截文案"),
    (r"网站防火墙|web\s*应用防火墙|安全策略.*拦截", "generic", "中文防火墙拦截文案"),
    (r"您的请求(?:存在异常|不合法|被拒绝|已被拦截)", "generic", "'您的请求存在异常' 类文案"),
    (r"非法(?:的)?请求|非法参数|恶意请求", "generic", "中文'非法请求'类文案"),
    (r"已被拦截|请求被拦截|拦截该请求", "generic", "中文'拦截'字样"),
]

#: 应用自身错误/鉴权结构 —— 命中且无厂商专属拦截指纹时, 短路成 "不是 WAF"。
#: (正则, 标签); 注意这里**不能**放 "forbidden"/"access denied" 这类词, 它们
#: 是拦截页也会用的通用措辞。
APP_ERROR_SIGNATURES: list[tuple[str, str, str]] = [
    # SQL 报错 = 漏洞信号, 绝不是拦截
    (r"you have an error in your sql syntax|warning:\s*mysql|mysqli?_", "",
     "SQL 报错回显"),
    (r"sqlstate\[|ora-\d{5}|unclosed quotation mark|microsoft ole db provider for sql server", "",
     "数据库报错回显"),
    (r"pg_query\(\)|postgresql.*error|sqlite3\.operationalerror", "", "数据库报错回显"),
    # 栈回溯/框架错误页
    (r"traceback \(most recent call last\)|at [\w.$]+\([\w.$]+\.java:\d+\)", "", "栈回溯"),
    (r"whitelabel error page|there was an unexpected error|泛型错误", "", "框架默认错误页"),
    (r"stack trace|debug mode|detailed error", "", "调试错误页"),
    # 应用鉴权文案
    (r"请先登录|请登录后|登录已过期|未登录|权限不足|无权限|没有权限|未授权", "", "应用鉴权文案"),
    (r"unauthorized|authentication required|login required|invalid token|token expired|"
     r"session expired|invalid credential", "", "应用鉴权文案"),
    (r"验证码错误|用户名或密码|密码错误", "", "应用业务错误文案"),
]

#: JS 挑战的结构标记: 必须两者共现 (挑战脚本标记 + 自动 reload) 才作为佐证记录。
JS_CHALLENGE_HINTS = ("__cf_chl", "cf-chl-", "challenge-platform", "challenge-form",
                      "jschl", "_incapsula_resource")
JS_RELOAD_HINTS = ("window.location.reload", "document.location.reload", "location.reload()")


# ---------------------------------------------------------------------------
# 结果结构
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WafVerdict:
    """一次响应/一次探测的防护判定结果。"""

    present: bool            # 是否判定为 WAF/防护设备拦截
    confidence: str          # "high" | "medium" | "low"
    vendor: str | None       # cloudflare/akamai/aws-waf/safedog/yunsuo/... 认不出为 "generic"
    block_kind: str | None   # "status" | "challenge" | "interstitial" | "reset" | "generic-error" | None
    retryable: bool          # 换编码/换语法重试是否值得
    signals: list[str]       # 具体命中依据, 便于写进证据/台账

    def summary(self) -> str:
        """一行中文摘要, 用于证据文件与台账 (不参与判定)。"""
        if not self.present:
            return f"未判定为 WAF 拦截 (confidence={self.confidence}, retryable={self.retryable})"
        who = self.vendor or "未识别厂商"
        return (f"疑似 WAF 拦截: vendor={who}, kind={self.block_kind}, "
                f"confidence={self.confidence}, retryable={self.retryable}, "
                f"依据 {len(self.signals)} 条")


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------

@lru_cache(maxsize=None)
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def normalize_headers(headers) -> dict[str, str]:
    """把各种形态的 headers 归一成 ``{小写头名: 值}``。

    调用方可能给 ``dict(resp.headers)``、httpx 的 multi-dict、或原始列表; 头名一律
    小写化以做到大小写不敏感, 同名多值 (如多个 ``set-cookie``) 用 ``", "`` 连接。
    """
    out: dict[str, str] = {}
    if not headers:
        return out
    items = headers.items() if isinstance(headers, dict) else headers
    for item in items:
        try:
            key, value = item
        except (TypeError, ValueError):
            continue
        if key is None:
            continue
        name = str(key).strip().lower()
        if isinstance(value, (list, tuple)):
            text = ", ".join(str(v) for v in value)
        else:
            text = "" if value is None else str(value)
        if name and name in out and text not in out[name]:
            out[name] = f"{out[name]}, {text}"
        elif name:
            out[name] = text
    return out


def _header_hits(table: list[tuple[str, str, str]],
                 headers: dict[str, str]) -> list[tuple[str, str]]:
    """返回 [(厂商, 命中依据)]; 表项: (头名, 值匹配串, 厂商)。"""
    hits: list[tuple[str, str]] = []
    for name, value, vendor in table:
        if name.endswith("*"):                       # 前缀通配, 如 x-akamai-*
            prefix = name[:-1]
            for key in sorted(headers):
                if not key.startswith(prefix):
                    continue
                if _value_match(headers[key], value):
                    hits.append((vendor, f"{key}: {headers[key][:80]}"))
        elif name in headers and _value_match(headers[name], value):
            hits.append((vendor, f"{name}: {headers[name][:80]}"))
    return hits


def _value_match(actual: str, pattern: str) -> bool:
    """空 pattern = 只看头是否存在; "=" 前缀 = 全等 (大小写不敏感); 否则子串匹配。"""
    if not pattern:
        return True
    if pattern.startswith("="):
        return actual.strip().lower() == pattern[1:].lower()
    return pattern.lower() in actual.lower()


def _body_hits(table: list[tuple[str, str, str]], low: str) -> list[tuple[str, str]]:
    """返回 [(厂商, 文案标签)]; 表项: (正则, 厂商, 标签)。"""
    hits: list[tuple[str, str]] = []
    for pattern, vendor, label in table:
        if _rx(pattern).search(low):
            hits.append((vendor, label))
    return hits


def _pick_vendor(pools: list[tuple[list[tuple[str, str]], int]]) -> str:
    """按证据强度选厂商; 同强度取先命中的那张表 (表顺序 = 具体性顺序)。"""
    best: tuple[int, str] | None = None
    for pool, weight in pools:
        for vendor, _ in pool:
            if best is None or weight > best[0]:
                best = (weight, vendor)
    return best[1] if best else "generic"


def _pool_vendors(hits: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """同一分项里按厂商去重, 避免 cf-ray + cf-cache-status 重复刷分。"""
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for vendor, sig in hits:
        if vendor in seen:
            continue
        seen.add(vendor)
        out.append((vendor, sig))
    return out


def identify_vendor(*, headers: dict[str, str], body: str) -> str | None:
    """被动识别链路里的防护厂商 (不看本次是否被拦), 供 recon/指纹阶段使用。

    只回答"有没有该厂商指纹", 不回答"是否被拦"; 判拦截请用 :func:`detect`。
    """
    hdr = normalize_headers(headers)
    low = (body or "").lower()
    pools = [
        (_pool_vendors(_header_hits(STRONG_HEADER_SIGNATURES, hdr)), 4),
        (_body_hits(BODY_CHALLENGE_SIGNATURES, low), 3),
        (_body_hits(BODY_SIGNATURES, low), 2),
        (_pool_vendors(_header_hits(HEADER_SIGNATURES, hdr)), 1),
    ]
    vendor = _pick_vendor(pools)
    return None if vendor == "generic" else vendor


# ---------------------------------------------------------------------------
# 主判定
# ---------------------------------------------------------------------------

def detect(
    *,
    status: int,
    headers: dict[str, str],
    body: str,
    baseline_status: int | None = None,
    baseline_body: str = "",
    elapsed_ms: int | None = None,
) -> WafVerdict:
    """综合状态码/响应头/正文/基线差异判定本次响应是否为 WAF 拦截。

    参数均为纯数据: ``status`` 取不到响应时给 0 (或 None); ``baseline_status`` /
    ``baseline_body`` 是同一参数上"正常取值"的基线响应, 用于识别"200→403"、
    "正文坍缩成拦截页"; ``elapsed_ms`` 仅作佐证, 不会单独成判。
    """
    hdr = normalize_headers(headers)
    text = body or ""
    low = text.lower()
    signals: list[str] = []

    # --- 0. 连接层: 压根没有响应, 这是最硬的拦截证据 -------------------------
    if status is None or status <= 0:
        signals.append(
            f"未收到 HTTP 响应 (status={status!r}) — 连接被重置/中断, "
            "典型防护设备直接断连行为; 换编码重试无法到达后端"
        )
        return WafVerdict(True, "high", None, "reset", False, signals)

    # --- 1. 取证 -------------------------------------------------------------
    strong_hdr = _pool_vendors(_header_hits(STRONG_HEADER_SIGNATURES, hdr))
    product_hdr = _pool_vendors(_header_hits(WAF_PRODUCT_HEADER_SIGNATURES, hdr))
    weak_hdr = [h for h in _pool_vendors(_header_hits(HEADER_SIGNATURES, hdr))
                if h[0] not in {v for v, _ in strong_hdr}]
    challenge_hits = _body_hits(BODY_CHALLENGE_SIGNATURES, low)
    challenge_vendor = [h for h in challenge_hits if h[0] != "generic"]
    challenge_generic = [h for h in challenge_hits if h[0] == "generic"]
    # 3xx 跳转挑战页: 只在跳转码下看 Location, 避免把 200 响应里的同名头当真
    redirect_hits = (_body_hits(REDIRECT_CHALLENGE_SIGNATURES,
                                hdr.get("location", "").lower())
                     if status in REDIRECT_STATUS_CODES else [])
    redirect_vendor = [h for h in redirect_hits if h[0] != "generic"]
    redirect_generic = [h for h in redirect_hits if h[0] == "generic"]
    vendor_body = _pool_vendors(_body_hits(BODY_SIGNATURES, low))
    generic_body = _body_hits(BODY_GENERIC_SIGNATURES, low)
    app_err = _body_hits(APP_ERROR_SIGNATURES, low)
    js_marker = (any(k in low for k in JS_CHALLENGE_HINTS)
                 and any(k in low for k in JS_RELOAD_HINTS))
    json_error = ("json" in hdr.get("content-type", "") and low.lstrip()[:1] in ("{", "["))

    status_block = status in BLOCK_STATUS_CODES
    gateway = status in GATEWAY_STATUS_CODES
    base_len = len(baseline_body or "")
    collapse = base_len >= BASELINE_MIN_LEN and len(text) < base_len * COLLAPSE_RATIO
    transition = (baseline_status is not None and 200 <= baseline_status < 400
                  and status in BLOCK_STATUS_CODES)
    slow = elapsed_ms is not None and elapsed_ms >= SLOW_MS
    #: 通用文案的"拦截上下文": 有拦截码/厂商指纹/基线变化才算数
    ctx = bool(status_block or transition or collapse or weak_hdr or strong_hdr
               or challenge_vendor)

    # --- 2. 打分 (每类证据独立计分, 依据逐条进 signals) ----------------------
    score = 0
    semantic = False       # 是否命中"拦截语义"(而非只是厂商存在/变慢)
    decisive = False       # 厂商专属强信号: 可压过应用错误短路
    challenge_counted = False
    body_block_counted = False

    for _, sig in challenge_vendor:
        score += 3
        semantic = decisive = challenge_counted = True
        signals.append(f"挑战页结构(强): {sig}")
    for _, sig in strong_hdr:
        score += 3
        semantic = decisive = True
        signals.append(f"厂商专属拦截头(强): {sig}")
    for _, sig in redirect_vendor:
        score += 3
        semantic = decisive = challenge_counted = True
        signals.append(f"3xx 跳转挑战页(强): {sig}")

    if redirect_generic:
        if weak_hdr or product_hdr or strong_hdr:
            score += 2
            semantic = challenge_counted = True
            signals += [f"跳转人机校验页(厂商指纹支持): {s}" for _, s in redirect_generic]
        else:
            signals += [f"跳转人机校验页但无厂商指纹支持, 不计分: {s}" for _, s in redirect_generic]

    if challenge_generic:
        if weak_hdr or strong_hdr or js_marker or status_block or transition or collapse:
            score += 2
            semantic = challenge_counted = True
            signals += [f"挑战/人机校验文案(上下文成立): {s}" for _, s in challenge_generic]
        else:
            signals += [f"人机校验文案但无结构/厂商/状态码支持, 不计分: {s}"
                        for _, s in challenge_generic]

    if js_marker:
        signals.append("JS 挑战结构: 挑战脚本标记 + 自动 reload 共现")

    if vendor_body:
        if status_block or transition or collapse or challenge_vendor:
            score += 2
            semantic = decisive = body_block_counted = True
            signals += [f"厂商专属拦截文案(上下文成立): {s}" for _, s in vendor_body]
        else:
            signals += [f"厂商专属拦截文案但状态码/基线均无拦截迹象, 不计分: {s}"
                        for _, s in vendor_body]

    if generic_body:
        if ctx:
            score += 2
            semantic = body_block_counted = True
            signals += [f"拦截页文案(上下文成立): {s}" for _, s in generic_body]
        else:
            signals += [f"正文里出现防护字样但无拦截上下文, 不计分: {s}" for _, s in generic_body]

    if status_block:
        score += 1
        semantic = True
        signals.append(f"状态码 {status} 命中拦截码谱 {sorted(BLOCK_STATUS_CODES)} (单独不构成判定)")

    for _, sig in weak_hdr:
        score += 1
        signals.append(f"厂商存在指纹(弱): {sig}")

    for _, sig in product_hdr:
        score += 1
        semantic = True
        signals.append(f"WAF 产品专属指纹(强于 CDN 通用指纹): {sig}")

    if transition:
        score += 1
        signals.append(f"基线状态迁移: baseline {baseline_status} → {status} (拦截码)")
    if collapse:
        score += 1
        signals.append(f"正文相对基线坍缩: {base_len}B → {len(text)}B (不足基线 {int(COLLAPSE_RATIO * 100)}%)")

    if slow and score >= 1:
        score += 1
        signals.append(f"耗时 {elapsed_ms}ms 明显偏慢, 仅作佐证加分 (不作唯一依据)")
    elif slow:
        signals.append(f"耗时 {elapsed_ms}ms 偏慢, 但无任何其它防护证据 → 不判 WAF")

    # --- 3. 负例短路 (优先于打分结果) ---------------------------------------
    if (app_err or json_error) and not decisive:
        why = app_err[0][1] if app_err else "JSON 错误结构"
        signals.append(
            f"正文是应用自身错误/鉴权响应 ({why}), 且无厂商专属拦截指纹 → "
            "判为应用自身行为, 不是 WAF (换编码绕过无意义)"
        )
        return WafVerdict(False, "high", None, None, False, signals)

    if status in NOT_FOUND_CODES and not decisive:
        signals.append(f"状态码 {status} 是资源不存在, 且无厂商专属拦截指纹 → 不是 WAF")
        return WafVerdict(False, "high", None, None, False, signals)

    # --- 4. 判定 -------------------------------------------------------------
    vendor = _pick_vendor([
        (strong_hdr, 4),
        (challenge_vendor, 4),
        (redirect_vendor, 4),
        (vendor_body if decisive else [], 3),
        (product_hdr, 3),
        (weak_hdr, 2),
    ])

    if score >= BLOCK_SCORE_THRESHOLD and semantic:
        if challenge_counted:
            kind = "challenge"
        elif gateway:
            kind = "generic-error"
        elif status_block:
            kind = "status"
        elif body_block_counted:
            kind = "interstitial"
        else:
            kind = "generic-error"
        retryable = kind not in ("reset", "generic-error")
        confidence = "high" if (vendor != "generic" and decisive) else "medium"
        signals.append(
            f"判定汇总: present=True, score={score}, vendor={vendor}, kind={kind}, "
            f"retryable={retryable}"
        )
        return WafVerdict(True, confidence, vendor, kind, retryable, signals)

    # 不构成拦截: 区分"歧义的拦截码"与"干净的正常响应"
    ambiguous = status_block and not app_err and not json_error
    if ambiguous:
        signals.append(
            f"仅命中拦截码谱 ({status}) 而没有任何 WAF 特征 → 不判 WAF、不报厂商; "
            "但换个编码复测一次比直接下结论更稳妥"
        )
    elif score >= BLOCK_SCORE_THRESHOLD and not semantic:
        signals.append("证据只说明该厂商存在于链路/响应变慢, 缺少拦截语义 → 不判 WAF")
    elif score == 0:
        signals.append(f"状态码 {status} 与正文均无防护/拦截特征 → 判定未被拦截")
    signals.append(f"判定汇总: present=False, score={score}, vendor=未确认")
    confidence = "low" if ambiguous else ("medium" if score else "high")
    return WafVerdict(False, confidence, None, None, bool(ambiguous), signals)


def looks_like_block(
    *,
    status: int,
    headers: dict[str, str],
    body: str,
    baseline_status: int | None = None,
    baseline_body: str = "",
) -> bool:
    """:func:`detect` 的布尔视图, 供只想知道"这次是不是被拦了"的调用方使用。

    语义与 ``detect(...).present`` 完全一致 (不含 ``elapsed_ms``); 需要依据/vendor/
    retryable 时请直接用 :func:`detect`。
    """
    return detect(
        status=status,
        headers=headers,
        body=body,
        baseline_status=baseline_status,
        baseline_body=baseline_body,
    ).present
