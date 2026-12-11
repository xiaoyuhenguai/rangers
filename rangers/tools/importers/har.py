from __future__ import annotations

import base64
import json
from pathlib import Path

from rangers.core.requests import Request
from rangers.core.traffic import persist_exchange, register_request


def _body(value: dict, *, empty: bool = False) -> bytes | None:
    text = value.get("text")
    if text is None:
        return b"" if empty else None
    return base64.b64decode(text, validate=True) if value.get("encoding") == "base64" else text.encode("utf-8")


def import_har(repo, ws: Path, path: Path) -> int:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    count = 0
    for entry in data.get("log", {}).get("entries", []):
        req, resp = entry.get("request", {}), entry.get("response", {})
        if not req.get("url", "").startswith(("http://", "https://")):
            continue
        post = req.get("postData") or {}
        headers = tuple((h["name"], h["value"]) for h in req.get("headers", []))
        request = Request(req.get("method", "GET"), req["url"], headers,
                          _body(post, empty="postData" not in req))
        tid = persist_exchange(repo, ws, request, status=resp.get("status"), source="har", trusted=0,
                               response_headers=[(h["name"], h["value"]) for h in resp.get("headers", [])],
                               response_body=_body(resp.get("content") or {}))
        register_request(repo, request, tid)
        # HAR metadata can identify parameter locations even when wire bytes are missing.
        for param in post.get("params", []):
            name = param.get("name")
            if name:
                location = "multipart" if "multipart" in post.get("mimeType", "") else "form"
                repo.add_surface_node(f"param:har:{tid}:{name}", "parameter", method=request.method,
                    url=request.url, attrs={"name": name, "in": location, "traffic_id": tid,
                                            "value": param.get("value"), "wire_missing": request.body is None})
        count += 1
    repo.add_event("traffic.import", {"format": "har", "count": count, "file": str(path)})
    return count
