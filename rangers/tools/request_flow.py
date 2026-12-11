from __future__ import annotations

import json
from dataclasses import replace

from rangers.core.requests import Request
from rangers.tools.http_client import send


def run_flow(repo, ws, cfg, flow_id: str, steps: list[dict], *, client=None) -> dict:
    definition = json.dumps(steps, sort_keys=True)
    row = repo.db.execute("SELECT * FROM request_flow WHERE id=?", (flow_id,)).fetchone()
    if row is not None and row["definition_json"] != definition:
        raise ValueError("Flow definition changed; use a new flow ID")
    if row is None:
        repo.db.execute("INSERT INTO request_flow (id,definition_json) VALUES (?,?)", (flow_id, definition))
        repo.db.commit()
    variables = json.loads(row["variables_json"]) if row else {}
    results = []
    ids = [s["id"] for s in steps]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate step IDs")
    for step in steps:
        previous = repo.db.execute("SELECT * FROM request_flow_step WHERE flow_id=? AND step_id=?", (flow_id, step["id"])).fetchone()
        if previous:
            if previous["status"] == "complete":
                results.append({"step": step["id"], "traffic_id": previous["traffic_id"], "reused": True})
                continue
            return {"result": "unknown" if previous["status"] == "running" else previous["status"],
                    "step": step["id"], "reason": previous["reason"] or "Prior request may have executed; explicit review required"}
        request = Request.from_dict(step["request"])
        def interpolate(text):
            for name, value in variables.items():
                text = text.replace("${" + name + "}", str(value))
            if "${" in text:
                raise ValueError("Flow variable is missing")
            return text
        body = request.body
        if b"${" in (body or b""):
            if body is None:
                raise ValueError("Interpolation requires a request body")
            body = interpolate(body.decode("utf-8")).encode("utf-8")
        request = replace(request, url=interpolate(request.url), body=body,
                          headers=tuple((k, interpolate(v)) for k, v in request.headers))
        repo.db.execute("INSERT INTO request_flow_step VALUES (?,?,'running',NULL,NULL)", (flow_id, step["id"]))
        repo.db.commit()
        result = send(repo, ws, cfg, request.method, request.url, body=request.body, headers=list(request.headers),
                      session=request.session, client=client, purpose="domain testing")
        status = "blocked" if result.get("blocked") else "unknown" if result.get("error") else "complete"
        if status == "complete":
            try:
                snapshot = repo.db.execute("SELECT response_body FROM request_snapshot WHERE traffic_id=?", (result["traffic_id"],)).fetchone()
                for name, pointer in step.get("extract", {}).items():
                    value = json.loads(snapshot["response_body"])
                    for key in pointer.strip("/").split("/") if pointer else []:
                        key = key.replace("~1", "/").replace("~0", "~")
                        value = value[int(key)] if isinstance(value, list) else value[key]
                    variables[name] = value
            except (ValueError, KeyError, TypeError, IndexError) as exc:
                status = "blocked"
                result["reason"] = f"Extraction failed after request completed: {exc}"
        repo.db.execute("UPDATE request_flow SET variables_json=? WHERE id=?", (json.dumps(variables), flow_id))
        repo.db.execute("UPDATE request_flow_step SET status=?,traffic_id=?,reason=? WHERE flow_id=? AND step_id=?",
                        (status, result.get("traffic_id"), result.get("reason") or result.get("error"), flow_id, step["id"]))
        repo.db.commit()
        repo.add_event("request-flow.step", {"flow": flow_id, "step": step["id"], "result": status, "traffic": result.get("traffic_id")})
        if status != "complete":
            return {"result": status, "step": step["id"], "reason": result.get("reason") or result.get("error")}
        results.append({"step": step["id"], "traffic_id": result["traffic_id"]})
    return {"result": "success", "steps": results, "variables": list(variables)}
