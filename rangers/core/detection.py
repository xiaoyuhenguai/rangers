"""检测判定原语: 报错签名分级 + 成对样本统计。

这是**唯一**的判定阈值来源: `agents/injection.py`(探测时的初判) 与
`core/validation.py`(独立重放后的严格判定) 必须调用同一组函数, 否则会出现
"探测说阳性、验证说不成立"的口径漂移 —— 那正是 OPTIMIZATION_ROADMAP.md §3.4
里两条验证链路强度倒挂的成因之一。

设计原则:
- 强签名 = 明确指向数据库引擎的报错句式, 可以作为报错注入的证据;
- 弱词 = 泛化的通用词 (syntax error / database error / oracle), **只能提示不能定案**;
  它们曾经被 `in` 匹配整段响应体, 导致任何提到 Oracle 的文档页都成假阳性;
- 统计判定 = 成对样本 (控制 vs 探针), 看中位数差与离散度, 而不是单次采样。
"""
from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field

# ---- 报错签名 ----------------------------------------------------------------

# 强签名: 命中即认定"这是数据库引擎吐出来的错", 并尽量指出方言。
STRONG_SQL_ERRORS: list[tuple[str, re.Pattern[str]]] = [
    ("oracle", re.compile(r"\bORA-\d{5}\b", re.I)),
    ("oracle", re.compile(r"\bquoted string not properly terminated\b", re.I)),
    ("oracle", re.compile(r"\boracle\.jdbc\b|\bOracle.*Driver\b", re.I)),
    ("mysql", re.compile(r"you have an error in your sql syntax", re.I)),
    ("mysql", re.compile(r"check the manual that corresponds to your (mysql|mariadb) server version", re.I)),
    ("mysql", re.compile(r"\bmysqli?_sql_exception\b|\bmysqli?_error\(\)", re.I)),
    ("mysql", re.compile(r"\bSQLSTATE\[42000\]", re.I)),
    ("mysql", re.compile(r"#10(64|62|45|42)\b")),  # MySQL 客户端错误号
    ("postgresql", re.compile(r"\bpostgresql.*\berror\b", re.I)),
    ("postgresql", re.compile(r"\bpg_query\(\)|\bPSQLException\b", re.I)),
    ("postgresql", re.compile(r"\bunterminated quoted string\b|\binvalid input syntax for\b", re.I)),
    ("mssql", re.compile(r"microsoft ole db provider for sql server", re.I)),
    ("mssql", re.compile(r"\bunclosed quotation mark after the character string\b", re.I)),
    ("mssql", re.compile(r"\bincorrect syntax near\b", re.I)),
    ("mssql", re.compile(r"\bSystem\.Data\.SqlClient\b", re.I)),
    ("sqlite", re.compile(r"\bsqlite3\.(operational|programming|database)error\b", re.I)),
    ("sqlite", re.compile(r"\bSQLite3::", re.I)),
    ("sqlite", re.compile(r"\bSQL logic error\b|\bunrecognized token:", re.I)),
    ("mysql", re.compile(r"\bXPATH syntax error:", re.I)),            # updatexml/extractvalue 的报错
]

# 注意: 不要把 `updatexml` / `extractvalue` / `SLEEP(` 这类**我们自己的 payload 词**当签名
# —— 目标把 payload 原样回显时, 响应里就会出现这些词, 那是回显不是报错。报错注入的判据是
# "XPATH syntax error:" 这种引擎措辞 (上面已有), 而不是函数名本身。

# 弱词: 只有它们命中时**不能**判定报错注入。保留下来是为了在台账里如实记录
# "看到了疑似特征但不够格", 而不是静默丢弃。
WEAK_SQL_ERRORS: list[re.Pattern[str]] = [
    re.compile(r"\bsyntax error\b", re.I),
    re.compile(r"\bsql syntax\b", re.I),
    re.compile(r"\bdatabase error\b", re.I),
    re.compile(r"\bdb query error\b", re.I),
    re.compile(r"\bsqlstate\b", re.I),
    re.compile(r"\boracle\b", re.I),
    re.compile(r"\bora-\b", re.I),
    re.compile(r"\bmysql server\b", re.I),
    re.compile(r"\bpostgresql\b", re.I),
    re.compile(r"\bodbc driver\b", re.I),
    re.compile(r"\bmssql\b", re.I),
    re.compile(r"\bsqlite\b", re.I),
]


@dataclass(frozen=True)
class SqlErrorMatch:
    strength: str            # "strong" | "weak" | "none"
    signature: str           # 命中的原文片段 (便于写进台账/证据)
    dbms: str | None         # 强签名能指出的方言; 弱词一律 None
    weak_hits: list[str] = field(default_factory=list)


def classify_sql_error(text: str, *, sent_payload: str = "") -> SqlErrorMatch:
    """区分"数据库引擎报错"与"页面里恰好出现了这些词"。

    `sent_payload` 给出这次请求发送的 payload 时启用**回显守卫**: 若命中的签名文本本身
    就是我们发出去的那段 payload (目标把输入原样回显了), 这条命中不算报错证据。
    没有这道守卫, 一个把参数回显到页面的应用会把任何含 SQL 词的回显都变成"报错注入"。
    """
    body = text or ""
    echo = (sent_payload or "").lower()
    for dbms, pattern in STRONG_SQL_ERRORS:
        match = pattern.search(body)
        if match:
            signature = match.group(0)
            if echo and signature.lower() in echo:
                continue
            return SqlErrorMatch("strong", signature[:120], dbms)
    weak = []
    for pattern in WEAK_SQL_ERRORS:
        match = pattern.search(body)
        if match and not (echo and match.group(0).lower() in echo):
            weak.append(match.group(0)[:120])
    if weak:
        return SqlErrorMatch("weak", weak[0], None, weak[:5])
    return SqlErrorMatch("none", "", None)


def is_strong_sql_error(text: str) -> bool:
    """严格判定用的布尔入口 (strong 才算)。"""
    return classify_sql_error(text).strength == "strong"

# ---- 成对样本统计 ------------------------------------------------------------

NOISE_LEN = 12          # 文本长度差低于此值视为噪声 (沿用原有阈值, 不要各自定义)
MIN_DELAY_MS = 800      # 探测初判: 探针比自身控制样本慢这么多才算"有时延信号"
MIN_PAIRS = 3           # 成对样本的最少组数


def paired_delay_signal(pairs: list[tuple[float, float]], *,
                        declared_delay_ms: float | None = None,
                        min_delta_ms: float = MIN_DELAY_MS,
                        min_pairs: int = MIN_PAIRS) -> dict:
    """时延注入的成对判定: (控制样本耗时, 探针耗时) → 判定 + 统计。

    两层用法 (同一函数, 不同阈值):
      - 探测初判: 不传 declared_delay_ms, 只看"探针稳定地比自己的控制样本慢";
      - 严格验证: 传 declared_delay_ms, 额外要求中位差达到声明延时的 0.8 倍。

    统计口径 (比"单次 delta >= 1000ms"可靠得多):
      - 中位差 >= 门槛 (中位数对单次抖动免疫);
      - 控制样本自身极差 < 25% 门槛 (排除"整个站点都在慢");
      - 成对差值的 MAD (中位绝对偏差) < 25% 门槛 (排除随机抖动)。
    """
    threshold = declared_delay_ms if declared_delay_ms else min_delta_ms
    if not threshold or threshold <= 0:
        return {"confirmed": False, "reason": "缺少可用的延时门槛", "stats": {}}
    usable = [(float(c), float(p)) for c, p in pairs
              if c is not None and p is not None]
    if len(usable) < min_pairs:
        return {"confirmed": False,
                "reason": f"成对样本不足 ({len(usable)}/{min_pairs})", "stats": {}}
    controls = [c for c, _ in usable]
    deltas = [p - c for c, p in usable]
    median_delta = statistics.median(deltas)
    mad = statistics.median([abs(d - median_delta) for d in deltas])
    control_spread = max(controls) - min(controls)
    stats = {"pairs": len(usable), "median_delta_ms": round(median_delta, 1),
             "mad_ms": round(mad, 1), "control_spread_ms": round(control_spread, 1),
             "threshold_ms": threshold, "deltas_ms": [round(d, 1) for d in deltas]}
    if median_delta < threshold * 0.8:
        return {"confirmed": False,
                "reason": f"中位延时差 {median_delta:.0f}ms 未达 {threshold * 0.8:.0f}ms",
                "stats": stats}
    if control_spread >= threshold * 0.25:
        return {"confirmed": False,
                "reason": f"控制样本自身抖动 {control_spread:.0f}ms 过大 (疑似整体变慢)",
                "stats": stats}
    if mad >= threshold * 0.25:
        return {"confirmed": False,
                "reason": f"成对差值离散度 {mad:.0f}ms 过大 (疑似随机抖动)",
                "stats": stats}
    return {"confirmed": True,
            "reason": f"中位延时差 {median_delta:.0f}ms 稳定复现 (MAD {mad:.0f}ms)",
            "stats": stats}


def paired_boolean_verdict(pairs: list[tuple[str, str]], *,
                           min_pairs: int = MIN_PAIRS,
                           noise_len: int = NOISE_LEN) -> dict:
    """布尔盲注的成对判定: (真条件响应体, 假条件响应体) 列表 → 判定 + 统计。

    判定规则 (A/A 对照思路):
      - 组数达标;
      - **每一组**的正文长度差都超过噪声下限 (不允许"三组里只成立一组");
      - 真样本内部、假样本内部各自稳定 —— 两侧极差必须小于两侧之间的最小差异,
        否则说明页面本身在随机变化, 差异不是条件造成的。
    """
    if len(pairs) < min_pairs:
        return {"confirmed": False, "reason": f"成对样本不足 ({len(pairs)}/{min_pairs})", "stats": {}}
    diffs = [abs(len(t) - len(f)) for t, f in pairs]
    if min(diffs) <= noise_len:
        return {"confirmed": False,
                "reason": f"存在样本差异 {min(diffs)} 字节未超噪声下限 {noise_len}",
                "stats": {"diffs": diffs}}
    true_lens = [len(t) for t, _ in pairs]
    false_lens = [len(f) for _, f in pairs]
    spread = max(max(true_lens) - min(true_lens), max(false_lens) - min(false_lens))
    stats = {"pairs": len(pairs), "diffs": diffs, "true_lens": true_lens,
             "false_lens": false_lens, "max_spread": spread, "min_diff": min(diffs)}
    if spread >= min(diffs):
        return {"confirmed": False,
                "reason": (f"样本自身波动 {spread} 字节 >= 最小差异 {min(diffs)} 字节 "
                           f"(差异可能来自页面随机变化)"),
                "stats": stats}
    return {"confirmed": True,
            "reason": (f"{len(pairs)} 组真假条件差异稳定 (最小差 {min(diffs)} 字节, "
                       f"自身波动 {spread} 字节)"),
            "stats": stats}
