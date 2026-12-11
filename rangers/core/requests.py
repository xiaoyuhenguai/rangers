from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote_plus, urlsplit, urlunsplit


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes | None = b""
    session: str = "anonymous"
    identity: str | None = None
    source_traffic: str | None = None

    def as_dict(self) -> dict:
        return {"version": 1, "method": self.method, "url": self.url,
                "headers": list(self.headers), "body_base64": None if self.body is None else base64.b64encode(self.body).decode("ascii"),
                "session": self.session, "identity": self.identity, "source_traffic": self.source_traffic}

    @classmethod
    def from_dict(cls, value: dict):
        raw = value.get("body_base64")
        return cls(value["method"], value["url"], tuple(tuple(h) for h in value.get("headers", [])),
                   None if raw is None else base64.b64decode(raw, validate=True),
                   value.get("session", "anonymous"), value.get("identity"), value.get("source_traffic"))

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")


def parse_raw(raw: bytes, url: str | None = None) -> Request:
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head, sep, body = raw.partition(separator)
    lines = head.decode("latin-1").splitlines()
    method, target, *_ = lines[0].split()
    headers = tuple(tuple(line.split(":", 1)) for line in lines[1:] if ":" in line)
    headers = tuple((k, v.lstrip(" \t")) for k, v in headers)
    if url is None:
        url = target
        if not url.startswith(("http://", "https://")):
            host = next((v for k, v in headers if k.lower() == "host"), "")
            if not host:
                raise ValueError("Origin-form request requires Host or explicit URL")
            url = "http://" + host + target
    return Request(method, url, headers, body if sep else None)


def render_raw(request: Request) -> bytes:
    if request.body is None:
        raise ValueError("Original request body is missing")
    p = urlsplit(request.url)
    target = (p.path or "/") + ("?" + p.query if p.query else "")
    headers = request.headers
    if not request.header("host"):
        headers = (("Host", p.netloc),) + headers
    head = "\r\n".join([f"{request.method} {target} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers])
    return head.encode("latin-1") + b"\r\n\r\n" + request.body


def _pairs(raw: str, name: str, value: str, occurrence: int, separator: str = "&") -> str:
    parts = raw.split(separator)
    seen = 0
    for i, part in enumerate(parts):
        key, eq, old = part.partition("=")
        if unquote_plus(key.strip()) == name:
            if seen == occurrence:
                parts[i] = key + "=" + quote(value, safe="")
                return separator.join(parts)
            seen += 1
    available = sorted({unquote_plus(part.partition("=")[0].strip())
                        for part in parts if part.strip()})
    raise ValueError(f"Parameter occurrence not found: {name}[{occurrence}] — "
                     f"available: {', '.join(available[:12]) or '(empty)'}")


def _json_span(text: str, path: list, start: int = 0) -> tuple[int, int]:
    decoder = json.JSONDecoder()
    while text[start].isspace():
        start += 1
    _, end = decoder.raw_decode(text, start)
    if not path:
        return start, end
    token = text[start]
    if token not in "[{":
        raise ValueError("JSON path does not address a container")
    pos = start + 1
    index = 0
    while pos < end - 1:
        while text[pos].isspace() or text[pos] == ",":
            pos += 1
        if text[pos] in "}]":
            break
        if token == "{":
            key, pos = decoder.raw_decode(text, pos)
            while text[pos].isspace() or text[pos] == ":":
                pos += 1
        else:
            key = index
        if str(key) == str(path[0]):
            return _json_span(text, path[1:], pos)
        _, pos = decoder.raw_decode(text, pos)
        index += 1
    raise ValueError(f"JSON path not found: {path}")


def mutate(request: Request, location: str, name: str, value, *, occurrence: int = 0,
           json_path: list | None = None) -> Request:
    if occurrence < 0:
        raise ValueError("Occurrence must be nonnegative")
    if request.body is None and location != "body":
        raise ValueError("Cannot replay missing original body")
    p = urlsplit(request.url)
    if location == "query":
        return replace(request, url=urlunsplit(p._replace(query=_pairs(p.query, name, str(value), occurrence))))
    if location == "path":
        parts = p.path.split("/")
        index = int(name)
        if index < 0 or index >= len(parts):
            raise ValueError("Path segment out of range")
        parts[index] = quote(str(value), safe="")
        return replace(request, url=urlunsplit(p._replace(path="/".join(parts))))
    headers = list(request.headers)
    if location in ("header", "cookie"):
        seen = 0
        for index, (key, old) in enumerate(headers):
            if location == "header" and key.lower() == name.lower():
                if seen == occurrence:
                    headers[index] = (key, str(value))
                    return replace(request, headers=tuple(headers))
                seen += 1
            elif location == "cookie" and key.lower() == "cookie":
                matches = sum(unquote_plus(v.partition("=")[0].strip()) == name for v in old.split(";"))
                if occurrence < seen + matches:
                    headers[index] = (key, _pairs(old, name, str(value), occurrence - seen, ";"))
                    return replace(request, headers=tuple(headers))
                seen += matches
        raise ValueError("Header/cookie occurrence not found")
    if location == "form":
        body = _pairs(request.body.decode("ascii"), name, str(value), occurrence).encode("ascii")
    elif location == "body":
        # 整 body 替换 (上游平台 mutation.ts 'body'); 保留方法/URL/其余头
        body = value if isinstance(value, bytes) else str(value).encode("utf-8")
    elif location == "json":
        text = request.body.decode("utf-8")
        if not text.strip():
            raise ValueError("Request body is empty — capture the JSON payload before mutating")
        # `keywords.code` 这种点号写法: 字面 key 优先, 找不到再按嵌套路径试一次。
        # 以前只认字面 key, agent 写嵌套字段会收到 "JSON path not found: ['keywords.code']",
        # 看起来像"字段不存在", 实际是路径写法没被识别。
        attempts = ([list(json_path)] if json_path is not None
                    else ([[name], name.split(".")] if "." in name else [[name]]))
        last_error = None
        for path in attempts:
            try:
                start, end = _json_span(text, path)
                break
            except (ValueError, IndexError) as exc:
                last_error = exc
        else:
            try:
                keys = list(json.loads(text))[:10] if text.lstrip().startswith("{") else []
            except ValueError:
                keys = []
            raise ValueError(f"JSON path not found: {attempts[-1]} ({last_error}); "
                             f"top-level keys: {keys}")
        body = (text[:start] + json.dumps(value, ensure_ascii=False) + text[end:]).encode("utf-8")
    elif location == "multipart":
        match = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', request.header("content-type"))
        if not match:
            raise ValueError("Multipart boundary missing")
        boundary = (match.group(1) or match.group(2)).encode("ascii")
        chunks = request.body.split(b"--" + boundary)
        seen = 0
        for i, chunk in enumerate(chunks):
            head, sep, part = chunk.partition(b"\r\n\r\n")
            field = re.search(br'(?:^|;)\s*name="([^"]+)"', head)
            if sep and field and field.group(1).decode("utf-8") == name:
                if seen == occurrence:
                    chunks[i] = head + sep + (value if isinstance(value, bytes) else str(value).encode("utf-8")) + b"\r\n"
                    break
                seen += 1
        else:
            raise ValueError("Multipart field not found")
        body = (b"--" + boundary).join(chunks)
    else:
        raise ValueError(f"Unsupported mutation location: {location}")
    headers = tuple((k, str(len(body)) if k.lower() == "content-length" else v) for k, v in headers)
    return replace(request, body=body, headers=headers)
