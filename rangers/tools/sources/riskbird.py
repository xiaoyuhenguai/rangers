"""风鸟 (riskbird) 企业信息源 —— 公司名/人名 → 企业 → 分支/投资/备案域名/小程序/APP/软著。

接口 (2026-09 实测, 原创复现; 需登录 cookie, 普通/VIP 账号均可):
- 企业联想:  GET  /riskbird-api/api/v1/companies/fast-search?key=<kw>&limit=N&queryType=1
- 企业查询:  GET  /api/ent/query?entName=<公司名>&entId=&fuzzyId=&position=
              → orderNo (后续维度查询令牌) + basicResult.apiData.list.jbxxInfo (工商信息)
                + basicResult.apiData.count (各维度数量)
- 维度列表:  POST /riskbird-api/api/v1/companies/dimension/list/<dimension>
              body: {"filterCnd":1,"page":1,"size":N,"orderNo":<orderNo>,"sortField":"","filterMap":{}}
    常用 dimension: companyBranch(分支) companyInvestDirect(对外投资) shareHolderGs(股东)
                   companyExecutive(主要人员) propertyIcp(网站备案=域名!) propertyMiniprogram(小程序)
                   propertyApp(APP) propertyCopyrightSoftware(软著) propertyPatent(专利) recentNews
必需请求头: `app-device: WEB` + `xs-content-type: application/json` (缺则 dimension 返回 500)。
"""
from __future__ import annotations

import time

from .base import SourceClient, SourceResult

BASE = "https://www.riskbird.com"
API = BASE + "/riskbird-api/api/v1"
QUERY_URL = BASE + "/api/ent/query"

# 维度名 → 中文标签 (报告/CSV 用)
DIMENSIONS = {
    "companyBranch": "分支机构",
    "companyInvestDirect": "对外投资",
    "companyGroup": "所属集团",
    "shareHolderGs": "股东",
    "companyExecutive": "主要人员",
    "propertyIcp": "网站备案",
    "propertyIcpLittle": "轻应用备案",
    "propertyMiniprogram": "小程序",
    "propertyApp": "APP",
    "propertyCopyrightSoftware": "软件著作权",
    "propertyPatent": "专利",
    "recentNews": "企业动态",
}

# 默认拉取的维度 (界面/报告都用得上; companyGroup 用于关联主体扩展)
DEFAULT_DIMENSIONS = ("companyBranch", "companyInvestDirect", "companyGroup",
                      "shareHolderGs", "propertyIcp", "propertyMiniprogram",
                      "propertyApp", "propertyCopyrightSoftware")


def client(cookie: str, *, timeout: float = 20.0, proxy: str | None = None,
           delay: float = 1.0) -> SourceClient:
    return SourceClient("riskbird", cookie, timeout=timeout, proxy=proxy, delay=delay,
                        headers={"referer": BASE + "/", "accept": "application/json",
                                 "app-device": "WEB", "xs-content-type": "application/json"})


def search_company(c: SourceClient, keyword: str, *, limit: int = 5) -> list[dict]:
    """公司名 → 候选企业 [(entName, entid, entStatus)]。"""
    data = c.get_json(f"{API}/companies/fast-search",
                      params={"key": keyword, "limit": limit, "queryType": 1})
    if not isinstance(data, dict) or data.get("code") != 20000:
        return []
    out = []
    for item in (data.get("data") or []):
        if isinstance(item, dict) and item.get("entName"):
            out.append({"entName": item.get("entName"), "entid": item.get("entid"),
                        "entStatus": item.get("entStatus") or item.get("ENTSTATUS")})
    return out


def query_company(c: SourceClient, ent_name: str) -> dict:
    """企业查询: 返回 {order_no, basic(工商信息), counts(维度计数)}。"""
    data = c.get_json(QUERY_URL, params={"entName": ent_name, "entId": "", "fuzzyId": "",
                                         "position": ""})
    if not isinstance(data, dict):
        return {"order_no": None, "basic": {}, "counts": {}}
    api = ((data.get("basicResult") or {}).get("apiData") or {})
    list_block = api.get("list") if isinstance(api.get("list"), dict) else {}
    basic = list_block.get("jbxxInfo") if isinstance(list_block.get("jbxxInfo"), dict) else {}
    counts = api.get("count") if isinstance(api.get("count"), dict) else {}
    # state==2 表示查询任务完成 (state=1 进行中)
    return {"order_no": data.get("orderNo"), "basic": basic, "counts": counts,
            "state": data.get("state")}


def dimension(c: SourceClient, order_no: str, name: str, *, size: int = 20,
              page: int = 1) -> dict:
    """拉一个维度列表 (分支/投资/备案域名/小程序/APP/软著...)。"""
    if not order_no:
        return {"name": name, "label": DIMENSIONS.get(name, name), "total": 0, "rows": []}
    payload = {"filterCnd": 1, "page": page, "size": size, "orderNo": order_no,
               "sortField": "", "filterMap": {}}
    data = c.post_json(f"{API}/companies/dimension/list/{name}", payload)
    if not isinstance(data, dict) or data.get("code") != 20000:
        return {"name": name, "label": DIMENSIONS.get(name, name), "total": 0, "rows": []}
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    return {"name": name, "label": DIMENSIONS.get(name, name),
            "total": inner.get("totalCount") or 0,
            "rows": [r for r in (inner.get("apiData") or []) if isinstance(r, dict)]}


def profile(cookie: str, company: str, *, dimensions: tuple = DEFAULT_DIMENSIONS,            size: int = 50, timeout: float = 20.0, proxy: str | None = None,
            delay: float = 1.0) -> SourceResult:
    """公司名 → 企业档案 (工商信息 + 指定维度列表)。"""
    with client(cookie, timeout=timeout, proxy=proxy, delay=delay) as c:
        if not c.configured:
            c.result.ok = False
            c.result.error = "未配置 cookie ([sources.riskbird] 或 RANGERS_RISKBIRD_COOKIE)"
            return c.result
        candidates = search_company(c, company)
        exact = next((x for x in candidates if x["entName"] == company), None)
        target = exact or (candidates[0] if candidates else {"entName": company})
        query = query_company(c, target["entName"])
        c.result.data = {
            "query": company,
            "matched": target,
            "candidates": candidates,
            "basic": query.get("basic") or {},
            "counts": {k: v for k, v in (query.get("counts") or {}).items() if v},
            "dimensions": {},
        }
        for dim in dimensions:
            row = dimension(c, query.get("order_no") or "", dim, size=size)
            c.result.data["dimensions"][dim] = row
        if not c.result.data["basic"]:
            c.result.ok = False
            c.result.error = c.result.error or "未取到工商信息 (cookie 失效或企业名不匹配)"
        return c.result


def check(cookie: str, *, sample: str = "腾讯", timeout: float = 20.0,
          proxy: str | None = None) -> dict:
    """检测风鸟 cookie: fast-search 解析企业名 → /api/ent/query 取工商信息, 判定登录态与 VIP。

    返回 {ok, logged_in, vip, detail, latency_ms}。
    注意: 直接用口语名 (如"腾讯") 查 /api/ent/query 拿不到 jbxxInfo, 要先用 fast-search 补全企业名。
    """
    started = time.time()
    out = {"source": "riskbird", "ok": False, "logged_in": False, "vip": None,
           "detail": "", "latency_ms": 0}
    with client(cookie, timeout=timeout, proxy=proxy, delay=0) as c:
        if not c.configured:
            out["detail"] = "未填写 cookie"
            return out
        found = search_company(c, sample, limit=1)
        ent_name = found[0]["entName"] if found else sample
        data = c.get_json(QUERY_URL, params={"entName": ent_name, "entId": "", "fuzzyId": "",
                                             "position": ""})
        out["latency_ms"] = int((time.time() - started) * 1000)
        if not isinstance(data, dict):
            err = c.result.error or "请求失败"
            out["detail"] = ("cookie 无效或已过期" if "50" in err or "40" in err else err)
            return out
        vip = data.get("vipInfo") if isinstance(data.get("vipInfo"), dict) else {}
        out["logged_in"] = bool(vip)
        out["vip"] = vip.get("status") or ("vip" if vip.get("isVip") else None)
        api = ((data.get("basicResult") or {}).get("apiData") or {})
        basic = ((api.get("list") or {}).get("jbxxInfo") or {})
        out["ok"] = bool(out["logged_in"] and basic.get("entName") and found)
        if out["ok"]:
            out["detail"] = (f"登录有效 ({out['vip'] or '普通'} 账号"
                             f"{'，VIP 至 ' + str(vip.get('vipEndTime')) if vip.get('vipEndTime') else ''})"
                             f" · 示例: {ent_name}")
        elif out["logged_in"]:
            out["detail"] = "已登录但示例企业没返回工商信息 (站点接口可能临时异常)"
        else:
            out["detail"] = "未登录 (风鸟 API 需要登录态: token/userinfo cookie 缺失或过期)"
    return out
