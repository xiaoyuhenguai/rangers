"""被动规则表达式 —— 兼容 MingDong/Burp 插件规则里的 `field op "value"` 语法。

为什么单独一个模块: 现成规则（`references/passive/imported-*.toml`）是**搬过来的**
资产, 表达式是它们的语言。要让"搬规则"真正可用, 就必须忠实实现这套语法, 而不是
把每条规则手改成 all_of/any_of —— 那既不可维护, 也无法复核。

支持的语法（与插件一致的最小子集）:

    comparison := field ('=' | '==' | '!=' | '~=') "value"
    unary      := '!' unary | '(' expr ')' | comparison
    term       := unary ('&&' unary)*
    expr       := term  ('||' term)*

字段: resp_body / resp_header / title / status_code / url / url_path / url_ext /
      mime_type / method / request / response / param_name / param_value
语义:
* `=` / `==`  → 子串包含（大小写不敏感, 除非规则声明 case_sensitive）
* `!=`        → 取反
* `~=`        → 正则搜索
* `param_name` / `param_value` 按**参数逐个绑定**求值, 存在任一参数满足即命中
  （两个字段互不干扰: 表达式里只写 param_name 时就不会被 param_value 影响）

解析失败一律抛 `ExprError`；加载期校验会把它变成可见的资产错误, 不静默跳过。
"""
from __future__ import annotations

import re

PARAM_FIELDS = {"param_name", "param_value"}


class ExprError(ValueError):
    pass


def tokenize(expr: str) -> list:
    tokens: list = []
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in "()":
            tokens.append(ch)
            i += 1
            continue
        for op in ("&&", "||", "!=", "~=", "=="):
            if expr.startswith(op, i):
                tokens.append(op)
                i += 2
                break
        else:
            if ch == "!":
                tokens.append("!")
                i += 1
            elif ch == "=":
                tokens.append("=")
                i += 1
            elif ch in "\"'":
                value, i = _read_string(expr, i)
                tokens.append(("str", value))
            else:
                j = i
                while j < n and (expr[j].isalnum() or expr[j] in "_.-"):
                    j += 1
                if j == i:
                    raise ExprError(f"无法识别的字符 {ch!r} (位置 {i})")
                tokens.append(("ident", expr[i:j]))
                i = j
            continue
    return tokens


def _read_string(expr: str, i: int) -> tuple[str, int]:
    quote = expr[i]
    i += 1
    buf: list[str] = []
    while i < len(expr):
        ch = expr[i]
        if ch == "\\" and i + 1 < len(expr):
            nxt = expr[i + 1]
            # 只还原引号/反斜杠; 其余保留反斜杠, 否则正则里的 \. \d 会被吃掉
            if nxt in (quote, "\\", '"', "'"):
                buf.append(nxt)
            else:
                buf.append("\\" + nxt)
            i += 2
            continue
        if ch == quote:
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1
    raise ExprError("字符串没有闭合")


class _Parser:
    def __init__(self, tokens: list):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            raise ExprError("表达式意外结束")
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise ExprError(f"多余的内容: {self.peek()!r}")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == "||":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_unary()
        while self.peek() == "&&":
            self.take()
            node = ("and", node, self.parse_unary())
        return node

    def parse_unary(self):
        token = self.peek()
        if token == "!":
            self.take()
            return ("not", self.parse_unary())
        if token == "(":
            self.take()
            node = self.parse_or()
            if self.take() != ")":
                raise ExprError("括号没有闭合")
            return node
        return self.parse_comparison()

    def parse_comparison(self):
        field = self.take()
        if not isinstance(field, tuple) or field[0] != "ident":
            raise ExprError(f"需要字段名, 得到 {field!r}")
        op = self.take()
        if op not in ("=", "==", "!=", "~="):
            raise ExprError(f"不支持的运算符 {op!r} (字段 {field[1]})")
        value = self.take()
        if not isinstance(value, tuple) or value[0] != "str":
            raise ExprError(f"{field[1]}{op} 的右侧必须是引号字符串")
        return ("cmp", field[1], op, value[1])


def parse(expr: str):
    """表达式 → AST；失败抛 ExprError。"""
    text = (expr or "").strip()
    if not text:
        raise ExprError("空表达式")
    tokens = tokenize(text)
    if not tokens:
        raise ExprError("空表达式")
    return _Parser(tokens).parse()


def fields_of(node, out: set[str] | None = None) -> set[str]:
    """表达式用到的字段集合（供调用方决定是否需要按参数逐个求值）。"""
    out = out if out is not None else set()
    kind = node[0]
    if kind in ("and", "or"):
        fields_of(node[1], out)
        fields_of(node[2], out)
    elif kind == "not":
        fields_of(node[1], out)
    elif kind == "cmp":
        out.add(node[1])
    return out


def _lower_value(ctx: dict, field: str) -> str:
    """大小写不敏感比较用的缓存：同一条流量的同一字段只 lower() 一次。

    `ctx` 是每次扫描新建的；按参数绑定求值时调用方必须传入独立的 `_lower={}`，
    否则第二个参数会命中第一个参数的缓存。
    """
    cache = ctx.get("_lower")
    if cache is None:
        cache = {}
        ctx["_lower"] = cache
    value = cache.get(field)
    if value is None:
        value = str(ctx.get(field, "")).lower()
        cache[field] = value
    return value


def _compare(field: str, op: str, expected: str, ctx: dict, case_sensitive: bool) -> bool:
    actual = ctx.get(field)
    if actual is None:
        actual = ""
    actual = str(actual)
    if op == "~=":
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            return re.search(expected, actual, flags) is not None
        except re.error as exc:
            raise ExprError(f"字段 {field} 的正则无法编译: {exc}") from exc
    if field == "status_code":
        same = actual == expected
    elif case_sensitive:
        same = expected in actual
    else:
        same = expected.lower() in _lower_value(ctx, field)
    return not same if op == "!=" else same


def evaluate(node, ctx: dict, *, case_sensitive: bool = False, evidence: list | None = None) -> bool:
    """求值；`evidence` 会收集第一个命中的 `字段="值"`（给 UI 备注用）。"""
    kind = node[0]
    if kind == "and":
        return (evaluate(node[1], ctx, case_sensitive=case_sensitive, evidence=evidence)
                and evaluate(node[2], ctx, case_sensitive=case_sensitive, evidence=evidence))
    if kind == "or":
        left = evaluate(node[1], ctx, case_sensitive=case_sensitive, evidence=evidence)
        if left:
            return True
        return evaluate(node[2], ctx, case_sensitive=case_sensitive, evidence=evidence)
    if kind == "not":
        return not evaluate(node[1], ctx, case_sensitive=case_sensitive, evidence=evidence)
    field, op, expected = node[1], node[2], node[3]
    matched = _compare(field, op, expected, ctx, case_sensitive)
    if matched and evidence is not None and op != "!=":
        evidence.append(f'{field}={expected}')
    return matched
