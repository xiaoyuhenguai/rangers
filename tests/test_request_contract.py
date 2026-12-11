import json

import httpx
import pytest

from rangers.config import RangersConfig
from rangers.core.requests import Request, mutate
from rangers.core.state import StateRepo
from rangers.core.traffic import load_request
from rangers.tools.http_client import send


def test_post_query_preserves_other_bytes():
    original = Request("POST", "http://t/p?q=a%20b&q=two&keep=%2f+%20", (("X-A", "1"), ("X-A", "2")), b"\x00\xff")
    changed = mutate(original, "query", "q", "new", occurrence=1)
    assert changed.url == "http://t/p?q=a%20b&q=new&keep=%2f+%20"
    assert changed.method == "POST"
    assert changed.body == original.body and changed.headers == original.headers


def test_form_preserves_duplicate_fields_encoding_and_method():
    original = Request("PATCH", "http://t/p", (("Content-Length", "27"),), b"x=first&x=second&other=%2f+%20")
    changed = mutate(original, "form", "x", "new", occurrence=1)
    assert changed.body == b"x=first&x=new&other=%2f+%20"
    assert changed.header("content-length") == str(len(changed.body))
    assert changed.method == "PATCH"


def test_nested_json_preserves_non_target_formatting():
    raw = b'{ "keep":1e3, "obj": {"items": [1, {"q":"old"}]}, "spaced" : true }'
    original = Request("POST", "http://t", body=raw)
    changed = mutate(original, "json", "q", "new", json_path=["obj", "items", 1, "q"])
    assert changed.body == raw.replace(b'"old"', b'"new"')


def test_multipart_preserves_binary_other_part():
    raw = b'--B\r\nContent-Disposition: form-data; name="a"\r\n\r\nold\r\n--B\r\nContent-Disposition: form-data; name="file"; filename="x.bin"\r\n\r\n\x00\xff\r\n--B--\r\n'
    original = Request("POST", "http://t", (("Content-Type", "multipart/form-data; boundary=B"),), raw)
    assert mutate(original, "multipart", "a", "new").body == raw.replace(b"old", b"new")


def test_header_cookie_path_isolation():
    original = Request("DELETE", "http://t/users/42?keep=%2f", (("X-A", "1"), ("X-A", "2"), ("Cookie", "sid=abc; uid=old; keep=a%20b")), b"binary\xff")
    assert mutate(original, "header", "x-a", "3", occurrence=1).headers[:2] == (("X-A", "1"), ("X-A", "3"))
    assert mutate(original, "cookie", "uid", "new").header("cookie") == "sid=abc; uid=new; keep=a%20b"
    changed = mutate(original, "path", "2", "43")
    assert changed.url == "http://t/users/43?keep=%2f" and changed.body == original.body


def test_missing_body_cannot_be_invented():
    with pytest.raises(ValueError, match="missing"):
        mutate(Request("POST", "http://t/?q=1", body=None), "query", "q", "2")


def test_http_preserves_full_binary_and_duplicate_headers(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_scope_origin("http", "t", 80)
    repo.grant_approval("P2", "domain testing", uses=2)
    body = b"\x00\xff" + b"x" * 2_000_001
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=body, headers=[("X-D", "1"), ("X-D", "2")])))
    result = send(repo, tmp_path, RangersConfig(), "POST", "http://t/p", purpose="domain testing", client=client,
                  headers=[("X-A", "1"), ("X-A", "2")], body=b"\xff\x00")
    request = load_request(repo, result["traffic_id"])
    assert request.body == b"\xff\x00"
    assert [(k, v) for k, v in request.headers if k.lower() == "x-a"] == [("x-a", "1"), ("x-a", "2")]
    row = repo.db.execute("SELECT * FROM request_snapshot").fetchone()
    assert row["response_body"] == body
    assert len(result["text"]) == 2_000_000
    assert json.loads(row["response_headers_json"])[:2] == [["x-d", "1"], ["x-d", "2"]]
    client.close()
    repo.close()


def test_named_sessions_isolate_cookies_and_anonymous(tmp_path):
    from rangers.tools.sessions import create_session, set_validity
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_scope_origin("http", "t", 80)
    create_session(repo, "alice", "user:alice")
    create_session(repo, "bob", "user:bob")
    seen = []
    def respond(request):
        seen.append(request.headers.get("cookie"))
        return httpx.Response(200, text="ok", headers={"set-cookie": "sid=alice; Path=/"})
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        for session in ("alice", "alice", "bob", "anonymous", "anonymous"):
            result = send(repo, tmp_path, RangersConfig(), "GET", "http://t/p", session=session, client=client)
        assert seen == [None, "sid=alice", None, None, None]
        set_validity(repo, "alice", False, "login expired")
        assert send(repo, tmp_path, RangersConfig(), "GET", "http://t/p", session="alice", client=client)["blocked"]
    repo.close()


def test_flow_extracts_and_reuses_completed_requests(tmp_path):
    from rangers.tools.request_flow import run_flow
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_scope_origin("http", "t", 80)
    seen = []
    def respond(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"object": {"id": 42}})
    steps = [{"id": "read", "request": Request("GET", "http://t/read").as_dict(), "extract": {"id": "/object/id"}},
             {"id": "use", "request": Request("GET", "http://t/object/${id}").as_dict()}]
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert run_flow(repo, tmp_path, RangersConfig(), "f", steps, client=client)["result"] == "success"
        assert run_flow(repo, tmp_path, RangersConfig(), "f", steps, client=client)["result"] == "success"
    assert seen == ["http://t/read", "http://t/object/42"]
    repo.close()


def test_flow_never_repeats_unknown_side_effect(tmp_path):
    from rangers.tools.request_flow import run_flow
    repo = StateRepo(tmp_path / "s.sqlite")
    repo.add_scope_origin("http", "t", 80)
    repo.grant_approval("P2", "domain testing", uses=3)
    seen = []
    def respond(request):
        seen.append(request)
        raise httpx.ReadTimeout("response lost", request=request)
    steps = [{"id": "write", "request": Request("POST", "http://t/write").as_dict()}]
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert run_flow(repo, tmp_path, RangersConfig(), "f", steps, client=client)["result"] == "unknown"
        assert run_flow(repo, tmp_path, RangersConfig(), "f", steps, client=client)["result"] == "unknown"
    assert len(seen) == 1
    repo.close()


def test_comparison_filters_do_not_modify_evidence(tmp_path):
    from rangers.core.traffic import persist_exchange
    from rangers.tools.comparison import compare
    repo = StateRepo(tmp_path / "s.sqlite")
    ids = [persist_exchange(repo, tmp_path, Request("GET", "http://t"), status=200,
                             response_body=json.dumps({"time": t, "value": 1}).encode()) for t in (1, 2)]
    before = list(repo.db._conn.iterdump())
    result = compare(repo, *ids, ignore_json_paths=["/time"])
    assert result["json_differences"] == []
    assert result["body"][0]["sha256"] != result["body"][1]["sha256"]
    assert list(repo.db._conn.iterdump()) == before
    repo.close()


def test_raw_replay_preserves_wire_request(tmp_path):
    import socket
    import threading
    from rangers.tools.raw_replay import replay
    from rangers.core.requests import render_raw
    repo = StateRepo(tmp_path / "s.sqlite")
    received = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        repo.add_scope_origin("http", "127.0.0.1", port)
        def serve():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(4096)
                received.append(data)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        thread = threading.Thread(target=serve)
        thread.start()
        request = Request("GET", f"http://127.0.0.1:{port}/p?q=1", (("X-A", "first"), ("X-A", "second")))
        result = replay(repo, tmp_path, RangersConfig(), request)
        thread.join(5)
    assert result["status"] == 200
    assert received == [render_raw(request)]
    repo.close()


def test_body_location_replaces_entire_body():
    original = Request("POST", "http://t/p?q=1", (("Content-Type", "text/plain"), ("Content-Length", "3"), ("X-A", "1")), b"old")
    changed = mutate(original, "body", "payload", b"\x00\xffnew")
    assert changed.body == b"\x00\xffnew"
    assert changed.method == "POST" and changed.url == original.url
    assert changed.header("content-length") == str(len(changed.body))
    assert changed.header("x-a") == "1"
    assert mutate(Request("POST", "http://t", body=b"x"), "body", "p", "你好").body == "你好".encode("utf-8")
    # 整 body 替换不需要原始 body
    assert mutate(Request("POST", "http://t", body=None), "body", "p", b"fresh").body == b"fresh"


def test_raw_replay_preserves_binary_body_and_duplicate_headers(tmp_path):
    import socket
    import threading
    from rangers.tools.raw_replay import replay
    repo = StateRepo(tmp_path / "s.sqlite")
    received = []
    body = b"\x00\xff\x00binary\xfe\x00"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        repo.add_scope_origin("http", "127.0.0.1", port)
        repo.grant_approval("P2", "domain testing", uses=1)

        def serve():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(4096)
                head, _, _ = data.partition(b"\r\n\r\n")
                length = int([l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")][0].split(b":", 1)[1])
                while len(data) < len(head) + 4 + length:
                    data += conn.recv(4096)
                received.append(data)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

        thread = threading.Thread(target=serve)
        thread.start()
        payload = (f"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                   "Content-Type: application/octet-stream\r\nX-A: 1\r\nX-A: 2\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n").encode("latin-1") + body
        request = Request("POST", f"http://127.0.0.1:{port}/upload",
                          (("Content-Type", "application/octet-stream"), ("X-A", "1"), ("X-A", "2")), body)
        result = replay(repo, tmp_path, RangersConfig(), request, raw=payload, purpose="domain testing")
        thread.join(5)
    assert result["status"] == 200
    assert received == [payload]
    assert "binary" not in (result["text"] or "")  # response 是独立内容, 与请求体无关
    repo.close()


def test_comparison_reports_header_status_and_timing(tmp_path):
    from rangers.core.traffic import persist_exchange
    from rangers.tools.comparison import compare
    repo = StateRepo(tmp_path / "s.sqlite")
    first = persist_exchange(repo, tmp_path, Request("GET", "http://t/p"), status=200,
                             response_headers=[("X-T", "1"), ("Date", "d")],
                             response_body=b'{"v":1,"t":1}', elapsed_ms=10)
    second = persist_exchange(repo, tmp_path, Request("GET", "http://t/p"), status=500,
                              response_headers=[("X-T", "2"), ("Date", "d")],
                              response_body=b'{"v":1,"t":2}', elapsed_ms=2400)
    result = compare(repo, first, second, ignore_json_paths=["/t"], ignore_headers=["date"],
                     timing_samples=[(10, 2400)])
    assert result["status"] == [200, 500]
    assert result["elapsed_ms"] == [10, 2400]
    assert result["headers"][0] == [["X-T", "1"]] and result["headers"][1] == [["X-T", "2"]]
    assert result["json_differences"] == []
    assert result["timing_samples"] == [(10, 2400)]
    assert result["body"][0]["sha256"] != result["body"][1]["sha256"]
    assert result["filters"]["headers"] == ["date"]
    repo.close()


def test_dotted_json_name_is_treated_as_nested_path():
    """`keywords.code` 应被当成嵌套路径 —— 否则 agent 以为字段不存在, 反复换参数名。"""
    raw = b'{"keywords": {"code": "own"}, "a.b": "literal"}'
    original = Request("POST", "http://t", (("Content-Type", "application/json"),), raw)
    assert mutate(original, "json", "keywords.code", "other").body == \
        b'{"keywords": {"code": "other"}, "a.b": "literal"}'
    # 真有字面 key "a.b" 时优先按字面改, 不能被点号拆开
    assert mutate(original, "json", "a.b", "v").body == \
        b'{"keywords": {"code": "own"}, "a.b": "v"}'


def test_missing_json_path_lists_top_level_keys():
    original = Request("POST", "http://t", (("Content-Type", "application/json"),),
                       b'{"keywords": {"code": "own"}}')
    with pytest.raises(ValueError) as exc:
        mutate(original, "json", "nope", "v")
    assert "top-level keys" in str(exc.value) and "keywords" in str(exc.value)


def test_missing_query_parameter_lists_available_names():
    original = Request("GET", "http://t/p?page=1&size=10")
    with pytest.raises(ValueError) as exc:
        mutate(original, "query", "offset", "1")
    assert "available: page, size" in str(exc.value)
