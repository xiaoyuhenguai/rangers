import base64

import httpx

from rangers.agent_chat.research_tools import make_research_tools
from rangers.config import RangersConfig
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange
from rangers.tools.oast import LocalOast


def test_oast_request_callback_correlation(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    service = LocalOast(repo, tmp_path)
    try:
        issued = service.issue()
        tid = persist_exchange(repo, tmp_path, Request("GET", "http://lab/ssrf?url=" + issued["url"]), status=200, response_body=b"queued")
        assert not service.associate(issued["token"], tid)["correlated"]
        with httpx.Client(trust_env=False) as client:
            assert client.get(issued["url"]).status_code == 204
        result = service.poll(issued["token"])
        assert result["correlated"] and result["traffic_id"] == tid
        assert (tmp_path / result["callbacks"][0]["evidence_path"]).is_file()
    finally:
        service.close()
        repo.close()


def test_research_paging_poc_and_refutation(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    tools = {t.name: t for t in make_research_tools(repo, tmp_path, RangersConfig())}
    content = b"binary\x00\xff" * 200
    tid = persist_exchange(repo, tmp_path, Request("GET", "http://lab/p"), status=200, response_body=content)
    first = tools["evidence_read"].invoke({"traffic_id": tid, "limit": 100})
    # 二进制 body → .txt 是 replace 渲染文本, 读出来是文本页而不是 raw base64
    assert "text" in first and first["encoding"] == "txt"
    assert first["text"] and first["next_offset"] is not None
    second = tools["evidence_read"].invoke({"traffic_id": tid, "offset": first["next_offset"], "limit": 100})
    assert second["offset"] == first["next_offset"]
    hypothesis = repo.add_blackboard("hypothesis", "Potential issue")
    assert repo.add_blackboard("hypothesis", " potential   ISSUE ") == hypothesis
    assert tools["hypothesis_refute"].invoke({"hypothesis_id": hypothesis, "traffic_ids": [tid], "reason": "Control disproves hypothesis"})["ok"]
    assert repo.list_blackboard()[0]["status"] == "refuted"
    poc = tools["poc_register"].invoke({"source": "local fixture", "content": "steps pending", "applicability": {"product": "lab"}, "steps": []})
    assert tools["poc_execute"].invoke(poc)["result"] == "blocked"
    assert not repo.list_findings()
    repo.close()


def test_evidence_read_prefers_plain_text_page(tmp_path):
    """LLM 读证据应拿到明文文本页 (response.txt), 而不是无意义的 base64。"""
    repo = StateRepo(tmp_path / "s.sqlite")
    tools = {t.name: t for t in make_research_tools(repo, tmp_path, RangersConfig())}
    body = "<html><body>你好 world " + "A" * 2000 + "</body></html>"
    tid = persist_exchange(repo, tmp_path, Request("GET", "http://lab/x"), status=200,
                           response_body=body.encode("utf-8"))
    # response.txt = raw 整体 (HTTP 头 + body) 的 UTF-8 渲染
    from rangers.core.traffic import persist_exchange as _pe  # noqa
    headers = (("content-type", "text/html"),)
    # 重建与 persist_exchange 相同的 raw 前缀, 便于断言
    prefix = ("HTTP/1.1 200\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers) + "\r\n\r\n").encode("latin-1")
    _ = prefix  # persist 用 response_headers 默认空, 直接按实际 raw 校验
    page = tools["evidence_read"].invoke({"traffic_id": tid, "limit": 500})
    assert "base64" not in page
    assert page["encoding"] == "txt"
    assert page["text"].startswith("HTTP/1.1 200")
    assert "你好 world" in page["text"]
    assert page["next_offset"] == 500
    # 翻页衔接: 尾部能拼回完整 body
    parts = [page["text"]]
    off = page["next_offset"]
    while off is not None:
        nxt = tools["evidence_read"].invoke({"traffic_id": tid, "offset": off, "limit": 500})
        parts.append(nxt["text"])
        off = nxt["next_offset"]
    joined = "".join(parts)
    assert body in joined
    # 请求侧也走明文
    req = tools["evidence_read"].invoke({"traffic_id": tid, "side": "request", "limit": 300})
    assert req["encoding"] == "txt" and req["text"]
    repo.close()


def test_base64_decode_tool(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    tools = {t.name: t for t in make_research_tools(repo, tmp_path, RangersConfig())}
    # 标准 base64 文本 → utf-8
    r1 = tools["base64_decode"].invoke({"data": base64.b64encode("你好rangers".encode()).decode()})
    assert r1["ok"] and r1["text"] == "你好rangers"
    # 缺 padding (服务端常见) → 自动补 = 再解
    import binascii
    raw = base64.b64encode("missing-pad".encode()).decode().rstrip("=")
    r2 = tools["base64_decode"].invoke({"data": raw})
    assert r2["ok"] and r2["text"] == "missing-pad"
    # 非 UTF-8 二进制 → bytes 提示
    r3 = tools["base64_decode"].invoke({"data": base64.b64encode(b"\x89PNG\r\n\x1a\n").decode()})
    assert r3["ok"] and r3["text"] is None and r3["bytes"] == 8
    # 非法输入 → error
    r4 = tools["base64_decode"].invoke({"data": "!!!not-base64!!!"})
    assert r4["ok"] is False
    repo.close()
