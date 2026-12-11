from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from rangers.core.requests import Request, render_raw
from rangers.core.state import new_id


def persist_exchange(repo, ws: Path, request: Request, *, status: int | None,
                     response_headers=(), response_body: bytes | None = None,
                     source: str = "http", trusted: int = 1, elapsed_ms: int | None = None,
                     raw_request: bytes | None = None, raw_response: bytes | None = None) -> str:
    directory = ws / "evidence" / new_id("ev")
    directory.mkdir(parents=True)
    req_raw = raw_request if raw_request is not None else (render_raw(request) if request.body is not None else None)
    res_raw = raw_response
    if res_raw is None and response_body is not None:
        res_raw = (f"HTTP/1.1 {status or 0}\r\n" + "\r\n".join(f"{k}: {v}" for k, v in response_headers) + "\r\n\r\n").encode("latin-1") + response_body
    for kind, raw in (("request", req_raw), ("response", res_raw)):
        if raw is not None:
            (directory / f"{kind}.raw").write_bytes(raw)
            (directory / f"{kind}.txt").write_text(raw[:2_000_000].decode("utf-8", "replace"), encoding="utf-8")
    p = urlsplit(request.url)
    evidence = str(directory.relative_to(ws))
    tid = repo.record_traffic(method=request.method, url=request.url, host=p.hostname or "", path=p.path or "/",
                              status=status, source=source, trusted=trusted,
                              req_headers=list(request.headers), resp_headers=list(response_headers), evidence_dir=evidence)
    repo.db.execute("INSERT INTO request_snapshot VALUES (?,?,?,?,?,?,?)", (
        tid, json.dumps(request.as_dict()), json.dumps(list(response_headers)), response_body,
        elapsed_ms, str((directory / "request.raw").relative_to(ws)) if req_raw is not None else None,
        str((directory / "response.raw").relative_to(ws)) if res_raw is not None else None,
    ))
    repo.db.commit()
    # 被动检测: 落地即打标签（Burp 被动插件式"流量右侧备注"）。运行期绝不阻断证据落库。
    try:
        from rangers.core import passive
        passive.scan_and_record(repo, tid)
    except Exception:
        pass
    return tid


def load_request(repo, traffic_id: str) -> Request:
    row = repo.db.execute("SELECT request_json FROM request_snapshot WHERE traffic_id=?", (traffic_id,)).fetchone()
    if row is None:
        raise ValueError(f"Traffic {traffic_id}: original request fields missing; recollect before replay")
    return replace(Request.from_dict(json.loads(row["request_json"])), source_traffic=traffic_id)


def register_request(repo, request: Request, traffic_id: str) -> None:
    p = urlsplit(request.url)
    route = f"route:{p.hostname}:{request.method}:{p.path or '/'}" + ("?" + p.query if p.query else "")
    repo.add_surface_node(route, "route", method=request.method, url=request.url,
                          attrs={"path": p.path or "/", "traffic_id": traffic_id})
    locations = [("query", parse_qsl(p.query, keep_blank_values=True))]
    ctype = request.header("content-type").lower()
    if request.body is not None and "application/x-www-form-urlencoded" in ctype:
        locations.append(("form", parse_qsl(request.body.decode("ascii"), keep_blank_values=True)))
    if request.body is not None and "application/json" in ctype:
        def leaves(value, path):
            if isinstance(value, dict):
                for key, child in value.items():
                    yield from leaves(child, path + [key])
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from leaves(child, path + [index])
            else:
                yield path, value
        try:
            locations.append(("json", list(leaves(json.loads(request.body), []))))
        except (ValueError, UnicodeError):
            pass
    for location, fields in locations:
        seen = {}
        for name, value in fields:
            key = json.dumps(name) if isinstance(name, list) else name
            occurrence = seen.get(key, 0)
            seen[key] = occurrence + 1
            identifier = f"param:{p.hostname}:{request.method}:{p.path}:{key}"
            if location != "query" or occurrence:
                identifier += f":{location}:{occurrence}"
            attrs = {"name": str(name[-1]) if isinstance(name, list) else name, "in": location,
                     "occurrence": occurrence, "value": value, "traffic_id": traffic_id, "parent": route}
            if isinstance(name, list):
                attrs["json_path"] = name
            repo.add_surface_node(identifier, "parameter", method=request.method, url=request.url, attrs=attrs)
            repo.add_surface_edge(route, identifier, "param")
