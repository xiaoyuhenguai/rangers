from __future__ import annotations

import json
from http.cookiejar import Cookie
from urllib.parse import urlsplit

import httpx


def create_session(repo, name: str, identity: str | None = None,
                   cookie_header: str = ""):
    """建/更新一个具名会话; 可以直接导入"已有登录态"的 Cookie 头。

    `identity` 会写进每条用该会话发出的请求快照 (request.identity) —— 验证器判
    "这个请求是谁发的"就靠它。只贴 Cookie 头而不建命名会话, identity 永远是 None,
    IDOR 类验证会一直返回 "Owner identity is not established"。

    `cookie_header` 形如 "a=1; b=2" (浏览器/登录响应里整段复制), 按当前目标的 host
    写入会话 cookie jar, 之后 http_request(session=name) 会自动带上。
    """
    if not name.strip() or name == "anonymous":
        raise ValueError("Named session must have a non-anonymous name")
    repo.db.execute(
        "INSERT INTO http_session (name,identity) VALUES (?,?)"
        " ON CONFLICT(name) DO UPDATE SET identity=excluded.identity",
        (name, identity))
    repo.db.commit()
    imported = 0
    skipped: list[str] = []
    header = (cookie_header or "").strip()
    if header:
        import httpx
        host = ""
        try:
            run = repo.get_run()
            target = str(run["target_url"] or "") if run else ""
            host = urlsplit(target).hostname or ""
        except Exception:
            host = ""
        jar = httpx.Cookies()
        pairs, skipped = _parse_cookie_header(header)
        for key, value in pairs:
            if host:
                jar.set(key, value, domain=host, path="/")
            else:
                jar.set(key, value)
            imported += 1
        save_cookies(repo, name, jar)
        # 显式导入 Cookie = 用户/agent 主动接管了一个已有登录态; 之前被
        # session_check 判过 invalid 的会话在这里恢复可用 (否则 restore 直接抛错,
        # 调用方只能退回"手贴 Cookie 头", identity 又丢了)。
        repo.db.execute("UPDATE http_session SET valid=1, validity_reason=? WHERE name=?",
                        ("cookies imported", name))
        repo.db.commit()
    repo.add_event("session.created", {"name": name, "identity": identity,
                                       "cookies": imported})
    return {"cookies": imported, "skipped": skipped,
            "warning": ("Cookie 头里没有解析出任何 name=value —— 检查是否贴成了整段 "
                        "Set-Cookie/带引号的 JSON" if header and not imported else "")}


# Set-Cookie 里的属性不是 cookie 本身; 整段贴进来时不能当成 key
_COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "samesite", "secure",
                 "httponly", "priority", "version", "comment", "partitioned"}


def _parse_cookie_header(header: str) -> tuple[list[tuple[str, str]], list[str]]:
    """从 Cookie 头 (或整段 Set-Cookie) 里取出 name=value。

    真实输入里常见两种"看起来对但静默失效"的写法:
      - `Cookie: a=1; b=2`  (带前缀) → 以前 key 变成 "Cookie: a", 一个都带不上;
      - `a=1; Path=/; HttpOnly`      → 属性被当成 cookie 存进 jar。
    两种都按"跳过"处理并回报, 而不是默默生成一个用不了的会话。
    """
    raw = str(header or "").strip()
    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()
    pairs: list[tuple[str, str]] = []
    skipped: list[str] = []
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        key, sep, value = part.partition("=")
        key = key.strip()
        if not sep or not key:
            if part and part.lower() not in _COOKIE_ATTRS:
                skipped.append(part[:24])
            continue
        if key.lower() in _COOKIE_ATTRS:
            skipped.append(key)
            continue
        pairs.append((key, value.strip().strip('"')))
    return pairs, skipped


def restore_cookies(repo, name: str) -> tuple[httpx.Cookies, str | None]:
    cookies = httpx.Cookies()
    if name == "anonymous":
        return cookies, None
    row = repo.db.execute("SELECT * FROM http_session WHERE name=?", (name,)).fetchone()
    if row is None or not row["valid"]:
        raise ValueError(f"Session {name} missing or invalid: {row['validity_reason'] if row else 'create session first'}")
    for value in json.loads(row["cookies_json"]):
        cookies.jar.set_cookie(Cookie(**value))
    return cookies, row["identity"]


def save_cookies(repo, name: str, cookies: httpx.Cookies):
    if name == "anonymous":
        return
    keys = ("version", "name", "value", "port", "port_specified", "domain", "domain_specified",
            "domain_initial_dot", "path", "path_specified", "secure", "expires", "discard",
            "comment", "comment_url", "rfc2109")
    values = [{**{key: getattr(c, key) for key in keys}, "rest": dict(c._rest)} for c in cookies.jar]
    repo.db.execute("UPDATE http_session SET cookies_json=? WHERE name=?", (json.dumps(values), name))
    repo.db.commit()


def set_validity(repo, name: str, valid: bool, reason: str):
    if not reason.strip():
        raise ValueError("Session validity requires a reason")
    repo.db.execute("UPDATE http_session SET valid=?,validity_reason=? WHERE name=?", (int(valid), reason, name))
    repo.db.commit()
    repo.add_event("session.validity", {"name": name, "valid": valid, "reason": reason})


def judge_logout_invalidation(*, logout: dict, verify: dict,
                              expect_marker: str | None = None) -> dict:
    """退出后旧 cookie 重放: 仍能读到受保护内容 → 会话没有失效（CWE-613）。

    纯判定（不发包），便于单测。`logout` 只用于记录状态码；结论看 `verify`。
    `invalidated`: True=已失效(正常) / False=未失效(问题) / None=无法判定。
    """
    from rangers.core.exposure import is_login_page
    if verify.get("blocked") or verify.get("error"):
        return {"invalidated": None, "reason": "验证请求被拦截或失败, 无法判定"}
    status = verify.get("status")
    text = verify.get("text") or ""
    if status in (401, 403):
        return {"invalidated": True, "reason": f"退出后重放返回 {status}"}
    if status is not None and 300 <= status < 400:
        return {"invalidated": True, "reason": f"退出后重放被重定向 ({status})"}
    if is_login_page(text):
        return {"invalidated": True, "reason": "退出后重放落到登录页"}
    if expect_marker and expect_marker in text:
        return {"invalidated": False,
                "reason": "退出后旧会话仍能读到受保护内容 (会话未失效)"}
    if status == 200:
        return {"invalidated": None,
                "reason": "退出后仍返回 200, 但未提供受保护内容标记, 需人工确认"}
    return {"invalidated": True, "reason": f"退出后重放返回 {status}"}


def check_logout(repo, ws, cfg, *, session: str, logout_url: str,
                 verify_url: str, expect_marker: str | None = None,
                 method: str = "GET") -> dict:
    """用命名会话执行"退出 → 旧 cookie 重放"的完整检查并落黑板/事件。"""
    from rangers.tools.http_client import send
    logout = send(repo, ws, cfg, method, logout_url, session=session,
                  purpose="logout-check")
    verify = send(repo, ws, cfg, method, verify_url, session=session,
                  purpose="logout-check")
    verdict = judge_logout_invalidation(logout=logout, verify=verify,
                                        expect_marker=expect_marker)
    repo.add_event("session.logout-check", {"session": session, "logout_url": logout_url,
                                            "verify_url": verify_url, **verdict})
    if verdict["invalidated"] is False:
        repo.add_blackboard(
            "exposure",
            f"会话未失效: {session} 退出后仍可访问 {verify_url} ({verdict['reason']})",
            author="session-check")
    return {"session": session, "logout": logout, "verify": verify, **verdict}
