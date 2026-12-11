from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from rangers.config import DEFAULT_DANGEROUS_PATH_REGEX

if TYPE_CHECKING:
    from rangers.core.state import StateRepo

METHOD_RISK = {
    "GET": "P1",
    "HEAD": "P1",
    "OPTIONS": "P1",
    # 业务写(登录/注册/留言/表单提交)是测试核心面: 自动放行, 危险路径词表兜底
    "POST": "P3",
    "PUT": "P2",
    "PATCH": "P2",
    "DELETE": "P2",
}
# 自动放行档: 读 + 业务写 (无需审批; 危险路径词表仍然拦截 logout/delete/reset 等)
AUTO_RISKS = {"P1", "P3"}
DEFAULT_RISK = "P2"


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    risk: str | None = None
    approval_id: int | None = None


class ScopeGuard:
    def __init__(
        self,
        repo: StateRepo,
        dangerous_path_regex: str | None = DEFAULT_DANGEROUS_PATH_REGEX,
        *,
        enforce: bool = True,
    ):
        self.repo = repo
        self.enforce = enforce
        self.dangerous_re = re.compile(dangerous_path_regex) if dangerous_path_regex else None

    def check(
        self,
        method: str,
        url: str,
        purpose: str = "",
        consume: bool = True,
    ) -> ScopeDecision:
        method = method.upper()
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return ScopeDecision(False, f"scheme '{parsed.scheme or '(empty)'}' not allowed (http/https only)")

        host = (parsed.hostname or "").lower()
        if not host:
            return ScopeDecision(False, "url has no host")

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if self.enforce:
            origins = {
                (row["scheme"], row["host"], row["port"])
                for row in self.repo.list_scope_origins()
            }
            if (parsed.scheme, host, port) not in origins:
                return ScopeDecision(
                    False,
                    f"origin {parsed.scheme}://{host}:{port} is out of scope",
                    risk=METHOD_RISK.get(method, DEFAULT_RISK),
                )

        if self.dangerous_re and self.dangerous_re.search(parsed.path or "/"):
            return ScopeDecision(False, f"path '{parsed.path}' matches dangerous-path pattern")

        risk = METHOD_RISK.get(method, DEFAULT_RISK)
        if risk in AUTO_RISKS:
            note = "(read-only)" if risk == "P1" else "(business write, auto)"
            if not self.enforce:
                return ScopeDecision(True, f"scope enforcement off, {risk} {note}", risk=risk)
            return ScopeDecision(True, f"in scope, {risk} {note}", risk=risk)

        approval = self.repo.find_valid_approval(risk, purpose)
        if approval is None:
            hint = f"rangers approvals grant <workspace> {risk} --purpose '{purpose or 'manual'}'"
            return ScopeDecision(
                False,
                f"{risk} risk ({method}) requires approval for purpose '{purpose or '(default)'}' — run `{hint}`",
                risk=risk,
            )
        if consume:
            self.repo.consume_approval(approval["id"])
        prefix = "scope enforcement off" if not self.enforce else "in scope"
        return ScopeDecision(
            True,
            f"{prefix}, {risk} approved (approval #{approval['id']})",
            risk=risk,
            approval_id=approval["id"],
        )
