from __future__ import annotations

import hashlib
import json
import re


def _json_diff(a, b, path=""):
    if type(a) is type(b) and isinstance(a, (dict, list)):
        left = a if isinstance(a, dict) else dict(enumerate(a))
        right = b if isinstance(b, dict) else dict(enumerate(b))
        for key in left.keys() | right.keys():
            pointer = path + "/" + str(key).replace("~", "~0").replace("/", "~1")
            if key not in left or key not in right:
                yield {"path": pointer, "before": left.get(key), "after": right.get(key), "presence_changed": True}
            else:
                yield from _json_diff(left[key], right[key], pointer)
    elif a != b:
        yield {"path": path, "before": a, "after": b}


def compare(repo, baseline: str, probe: str, *, ignore_json_paths=(), ignore_headers=(),
            body_filters=(), timing_samples=()) -> dict:
    def read(tid):
        row = repo.db.execute("SELECT t.status,s.* FROM traffic t JOIN request_snapshot s ON s.traffic_id=t.id WHERE t.id=?", (tid,)).fetchone()
        if row is None or row["status"] is None or row["response_body"] is None:
            raise ValueError(f"Completed response missing: {tid}")
        body = bytes(row["response_body"])
        text = body.decode("utf-8", "replace")
        for pattern in body_filters:
            text = re.sub(pattern, "<dynamic>", text)
        headers = [h for h in json.loads(row["response_headers_json"]) if h[0].lower() not in {h.lower() for h in ignore_headers}]
        return row, body, text, headers
    a, raw_a, text_a, headers_a = read(baseline)
    b, raw_b, text_b, headers_b = read(probe)
    try:
        changes = [c for c in _json_diff(json.loads(text_a), json.loads(text_b)) if not any(c["path"] == p or c["path"].startswith(p + "/") for p in ignore_json_paths)]
    except ValueError:
        changes = None
    return {"baseline": baseline, "probe": probe,
            "status": [a["status"], b["status"]], "headers": [headers_a, headers_b],
            "body": [{"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)} for raw in (raw_a, raw_b)],
            "filtered_body_equal": text_a == text_b, "json_differences": changes,
            "elapsed_ms": [a["elapsed_ms"], b["elapsed_ms"]], "timing_samples": list(timing_samples),
            "filters": {"json_paths": list(ignore_json_paths), "headers": list(ignore_headers), "body": list(body_filters)}}
