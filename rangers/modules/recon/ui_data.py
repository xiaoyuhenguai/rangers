"""测绘面板数据组装: workspace 里的 recon 产物 → 界面用的结构化 JSON。

界面 (资产测绘面板) 分区与来源:
- 顶部搜索栏: 目标输入 + 查询/导出/配置 Cookie + 开关组 (控股子公司/端口扫描/Web指数/代理)
- 四张信息卡: 网站信息 / 备案信息 / 域名信息 / 企业信息
- 标签栏 (带计数): ICP / 端口 / 子域名 / IP反查 / 历史IP / 分支机构 / 投资关系 / 股东关系 / 版权信息 / APP / 小程序
- 数据表格: 每个标签一张表

数据只来自**已落盘的真实产物** (assets.json / company.json); 拿不到的字段如实留空 ("-") 或计数为 0,
不编造。
"""
from __future__ import annotations

import json
from pathlib import Path

# 标签定义: key → (显示名, 表格列)
TAB_DEFS = (
    ("icp", "ICP", ("序号", "备案号", "网站域名", "网站名称", "性质", "主体名称", "审核时间")),
    ("port", "端口", ("序号", "主机", "IP", "端口", "服务", "标题", "来源")),
    ("subdomain", "子域名", ("序号", "子域名", "IP", "状态", "标题", "技术指纹", "优先级")),
    ("same_ip", "IP反查", ("序号", "同IP站点", "标题", "BR", "PR", "来源IP")),
    ("history_ip", "历史IP", ("序号", "主机", "IP", "来源", "时间")),
    ("branch", "分支机构", ("序号", "分支机构", "状态", "负责人")),
    ("invest", "投资关系", ("序号", "被投资企业", "状态")),
    ("shareholder", "股东关系", ("序号", "股东", "类型", "持股比例")),
    ("copyright", "版权信息", ("序号", "软件名称", "版本", "登记号", "登记日期")),
    ("app", "APP", ("序号", "应用名称", "下载量级", "更新时间", "简介")),
    ("miniapp", "小程序", ("序号", "小程序名称", "分类")),
)


def _load(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _cell(value, limit: int = 60) -> str:
    if value is None or value == "":
        return "-"
    text = str(value).strip()
    return (text[: limit - 1] + "…") if len(text) > limit else text


def find_targets(ws: Path) -> list[str]:
    """该 workspace 下已经跑过测绘的目标 (recon/<目标>/ 目录名)。"""
    root = ws / "recon"
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir() and (p / "assets.json").is_file())


def _pick_target(ws: Path, target: str | None) -> str | None:
    targets = find_targets(ws)
    if not targets:
        return None
    if target and target in targets:
        return target
    return targets[0]


# ---- 四张信息卡 ----

def _cards(assets: dict, company: dict) -> dict:
    basic = (company or {}).get("basic") or {}
    domains = assets.get("domains") or []
    first = domains[0] if domains else {}
    aizhan = first.get("aizhan") or {}
    beian = aizhan.get("beian") or {}
    seo = aizhan.get("seo") or {}
    whois = first.get("whois") or {}
    host = next((a for a in (assets.get("assets") or []) if a.get("host") == first.get("domain")), {})
    site_ip = host.get("ip") or "-"
    if site_ip != "-":
        ip_assets = next((a for a in (assets.get("assets") or []) if a.get("ip") == site_ip), {})
        site_ip = _cell(f"{site_ip}")

    return {
        "site": {
            "title": "网站信息",
            "rows": [
                ["网站域名", _cell(first.get("domain"))],
                ["网站 IP", site_ip],
                ["权重 PR", f"百度 ({seo.get('baidu_weight') or 0}) 谷歌 ({seo.get('google_weight') or 0})"],
                ["权重 RK", f"搜狗 ({seo.get('sogou_weight') or 0}) 360 ({seo.get('so_weight') or 0})"],
                ["预估流量", (f"IP {seo.get('estimated_ip')} / PV {seo.get('estimated_pv')}"
                              if (seo.get("estimated_ip") or seo.get("estimated_pv")) else "-")],
            ],
        },
        "icp": {
            "title": "备案信息",
            "rows": [
                ["备案号", _cell(beian.get("icp"))],
                ["性质", _cell(beian.get("nature"))],
                ["主体名称", _cell(beian.get("name") or basic.get("entName"))],
                ["审核时间", _cell(beian.get("audit_date"))],
            ],
        },
        "domain": {
            "title": "域名信息",
            "rows": [
                ["注册机构", _cell(whois.get("registrar") or basic.get("regOrg"))],
                ["域名时长", _cell(whois.get("age"))],
                ["注册邮箱", _cell(whois.get("email"), 80)],
                ["服务类型", _cell(host.get("server"))],
                ["注册时间", _cell(whois.get("registered"))],
            ],
        },
        "company": {
            "title": "企业信息",
            "rows": [
                ["主体名称", _cell(basic.get("entName") or (company or {}).get("query"))],
                ["法人代表", _cell(basic.get("personName"))],
                ["注册资本", _cell(basic.get("regConcat"))],
                ["成立/参保", f"{_cell(basic.get('esDate'))} / {_cell(basic.get('yrEnpNum'))} 人"],
                ["状态", _cell(basic.get("entStatus"))],
            ],
        },
    }


# ---- 标签表格 ----

def _tables(assets: dict, company: dict, ws_survey_dir: Path) -> dict[str, list[list[str]]]:
    dims = (company or {}).get("dimensions") or {}
    basic = (company or {}).get("basic") or {}
    subject = basic.get("entName") or (company or {}).get("query") or "-"

    def rows_of(dim: str) -> list[dict]:
        return ((dims.get(dim) or {}).get("rows") or [])

    icp_rows = []
    for i, r in enumerate(rows_of("propertyIcp"), 1):
        icp_rows.append([str(i), _cell(r.get("icpnum")), _cell(r.get("hostname")),
                         _cell(r.get("webname")), _cell(r.get("enttype") or "企业"),
                         _cell(subject, 40), _cell(r.get("shdate"))])
    # 风鸟没给备案域名时, 回落到资产里发现的域名 (来源标注在子域名表)
    if not icp_rows:
        for i, d in enumerate(assets.get("domains") or [], 1):
            beian = (d.get("aizhan") or {}).get("beian") or {}
            icp_rows.append([str(i), _cell(beian.get("icp")), _cell(d.get("domain")), "-",
                             _cell(beian.get("nature") or "企业"), _cell(beian.get("name"), 40),
                             _cell(beian.get("audit_date"))])

    port_rows = []
    for i, r in enumerate(_load_ports(ws_survey_dir), 1):
        port_rows.append([str(i), _cell(r.get("host")), _cell(r.get("ip")), _cell(r.get("port")),
                          _cell(r.get("service")), _cell(r.get("title")), _cell(r.get("source"))])

    sub_rows = []
    for i, a in enumerate(assets.get("assets") or [], 1):
        host = a.get("host") or ""
        root = a.get("domain") or ""
        if not root or host == root:
            continue
        sub_rows.append([str(i), _cell(host), _cell(a.get("ip")), _cell(a.get("status")),
                         _cell(a.get("title"), 40), _cell(a.get("techs"), 40),
                         _cell(a.get("priority"))])

    same_rows = []
    n = 0
    for ip, sites in (assets.get("same_ip") or {}).items():
        for s in sites or []:
            n += 1
            same_rows.append([str(n), _cell(s.get("domain")), _cell(s.get("title"), 40),
                              _cell(s.get("br")), _cell(s.get("pr")), _cell(ip)])

    hist_rows = []
    for i, row in enumerate(_load_ip_history(ws_survey_dir), 1):
        hist_rows.append([str(i), _cell(row.get("host")), _cell(row.get("ip")),
                          _cell(row.get("source")), _cell(row.get("seen_at"))])
    if not hist_rows:                       # 老产物没有快照文件 → 用当前解析结果兜底
        for i, a in enumerate(assets.get("assets") or [], 1):
            if not a.get("ip"):
                continue
            hist_rows.append([str(i), _cell(a.get("host")), _cell(a.get("ip")),
                              _cell(a.get("sources")), _cell(assets.get("generated_at"))])

    branch_rows = [[str(i), _cell(r.get("brName"), 50), _cell(r.get("brStatus")),
                    _cell(r.get("brPrincipal"))]
                   for i, r in enumerate(rows_of("companyBranch"), 1)]
    invest_rows = [[str(i), _cell(r.get("entName"), 50), _cell(r.get("entStatus"))]
                   for i, r in enumerate(rows_of("companyInvestDirect"), 1)]
    holder_rows = [[str(i), _cell(r.get("shareholderName"), 40), _cell(r.get("shareholderTypeText")),
                    _cell(r.get("fundedRatio") or r.get("investRatio"))]
                   for i, r in enumerate(rows_of("shareHolderGs"), 1)]
    copyright_rows = [[str(i), _cell(r.get("sname"), 50), _cell(r.get("vnum")), _cell(r.get("snum")),
                       _cell(r.get("rdate"))]
                      for i, r in enumerate(rows_of("propertyCopyrightSoftware"), 1)]
    app_rows = [[str(i), _cell(r.get("appname"), 40), _cell(r.get("downloadCountLevel")),
                 _cell(r.get("updateDateAndroid") or r.get("updateDateIos")), _cell(r.get("brief"), 40)]
                for i, r in enumerate(rows_of("propertyApp"), 1)]
    mini_rows = [[str(i), _cell(r.get("name"), 40), _cell(r.get("cate"))]
                 for i, r in enumerate(rows_of("propertyMiniprogram"), 1)]

    return {"icp": icp_rows, "port": port_rows, "subdomain": sub_rows, "same_ip": same_rows,
            "history_ip": hist_rows, "branch": branch_rows, "invest": invest_rows,
            "shareholder": holder_rows, "copyright": copyright_rows, "app": app_rows,
            "miniapp": mini_rows}


def _load_ports(survey_dir: Path) -> list[dict]:
    """端口数据 (端口扫描开关开启时由专用探测写入 ports.json; 没有就是空)。"""
    data = _load(survey_dir / "ports.json")
    rows = data.get("ports")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _load_ip_history(survey_dir: Path) -> list[dict]:
    """IP 历史快照 (每次测绘追加的 ip-history.jsonl): 用于看解析变更。"""
    path = survey_dir / "ip-history.jsonl"
    if not path.is_file():
        return []
    rows: list[dict] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if isinstance(row, dict):
                rows.append(row)
    except (OSError, json.JSONDecodeError):
        return rows
    return rows


def build_survey(ws: Path, target: str | None = None) -> dict:
    """组装测绘面板数据; 无产物时返回 found=False (界面显示"去查询")。"""
    picked = _pick_target(ws, target)
    targets = find_targets(ws)
    if picked is None:
        return {"found": False, "targets": targets, "target": target or "",
                "tabs": [], "tables": {}, "cards": {}, "counts": {},
                "switches": {}, "sources": []}

    out_dir = ws / "recon" / picked
    assets = _load(out_dir / "assets.json")
    company = _load(out_dir / "company.json")
    sources_doc = _load(out_dir / "sources.json")
    tables = _tables(assets, company, out_dir)
    counts = {key: len(tables.get(key) or []) for key, _label, _cols in TAB_DEFS}

    sources = []
    for res in (sources_doc.get("results") or []):
        if not isinstance(res, dict):
            continue
        data = res.get("data") or {}
        sources.append({
            "name": res.get("source"),
            "ok": bool(res.get("ok")),
            "error": res.get("error"),
            "detail": (data.get("domain") or data.get("target") or data.get("query")
                       or data.get("matched", {}).get("entName") if isinstance(data, dict) else None),
        })

    return {
        "found": True,
        "target": picked,
        "targets": targets,
        "kind": assets.get("kind") or "company",
        "generated_at": assets.get("generated_at") or "",
        "counts": counts,
        "cards": _cards(assets, company),
        "tabs": [{"key": k, "label": label, "count": counts.get(k, 0)} for k, label, _c in TAB_DEFS],
        "columns": {k: list(cols) for k, _l, cols in TAB_DEFS},
        "tables": tables,
        "same_ip": assets.get("same_ip") or {},
        "secrets": assets.get("secrets") or [],
        "sources": sources,
        "source_errors": sources_doc.get("errors") or [],
        "counts_summary": assets.get("counts") or {},
        "coverage_note": _coverage_note(assets.get("coverage") or {}, counts),
        "source_note": _source_note(assets.get("coverage") or {}),
    }


def _source_note(coverage: dict) -> str:
    """一行"各源贡献了什么" —— 免得看着像只用了某一个源。"""
    contrib = coverage.get("contrib") or {}
    if not contrib:
        return ""
    bits = []
    rb = contrib.get("riskbird") or {}
    if rb.get("domains") or rb.get("dimensions"):
        bits.append(f"风鸟: 备案域名 {rb.get('domains', 0)} 个 / 维度 {rb.get('dimensions', 0)} 项")
    az = contrib.get("aizhan") or {}
    if az:
        parts = [f"备案 {az.get('beian', 0)} 条", f"反查域名 {az.get('domains', 0)} 个"]
        if az.get("same_ip_sites"):
            parts.append(f"同IP站点 {az['same_ip_sites']} 个")
        if az.get("reverse"):
            parts.append("反查 " + ", ".join(az["reverse"][:2]))
        bits.append("爱站: " + " / ".join(parts))
    cz = contrib.get("chinaz") or {}
    if cz:
        bits.append(f"站长之家: whois {cz.get('whois', 0)} 条")
    sub = contrib.get("subdomain_sources") or {}
    if sub:
        src_names: dict[str, int] = {}
        for rep in sub.values():
            for name, status in rep.items():
                if str(status).startswith("200"):
                    src_names[name] = src_names.get(name, 0) + 1
        if src_names:
            bits.append("子域源: " + ", ".join(f"{k}×{v}" for k, v in src_names.items()))
    return "数据来源 → " + " · ".join(bits) if bits else ""


def _coverage_note(coverage: dict, counts: dict) -> str:
    """给界面的一句"覆盖度说明": 结果少时告诉用户为什么、怎么扩 (不让人干瞪眼)。"""
    if not coverage:
        return ""
    parts: list[str] = []
    icp_total = coverage.get("icp_total")
    if icp_total is not None:
        parts.append(f"该主体备案网站 {icp_total}")
    if coverage.get("group"):
        parts.append(f"所属集团「{coverage['group']}」")
    if coverage.get("light_apps"):
        parts.append(f"轻应用备案 {coverage['light_apps']} (无独立域名, 不进资产池)")
    related = coverage.get("related_total") or 0
    if related:
        if coverage.get("expanded"):
            parts.append(f"已展开关联主体 {len(coverage.get('related_subjects') or [])}/{related} 家"
                         f" (分支/对外投资/集团)")
        else:
            parts.append(f"⚠️ 关联主体 {related} 家未展开 — 打开「控股子公司」开关可查其备案域名")
    if counts.get("subdomain", 0) == 0 and coverage.get("sub_roots"):
        parts.append(f"子域为 0: 对 {coverage['sub_roots']} 个根域查到 0 条证书记录 "
                     "(边缘域名常见; 主域名可单独立项探测)")
    return " · ".join(parts)
