"""漏洞流量归档工具: 检索/备注/绑定/送重发器/推卡片。"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from rangers.agent_chat.case_tools import make_case_tools
from rangers.config import RangersConfig
from rangers.core.agents import _load_custom  # noqa: F401  (确保模块可导入)
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


@pytest.fixture()
def case(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    repo = StateRepo(ws / DB_NAME)
    repo.db.execute("INSERT INTO traffic(id,source,trusted,method,url,host,path,status,"
                    "req_headers_json,resp_headers_json,evidence_dir,created_at) "
                    "VALUES ('t1','http_request',1,'POST','https://x.test/review/list','x.test',"
                    "'/review/list',200,'{}','{}','',?)", (time.time(),))
    repo.db.execute("INSERT INTO request_snapshot(traffic_id,request_json,response_headers_json,"
                    "response_body,elapsed_ms,raw_request_path,raw_response_path) VALUES (?,?,?,?,?,?,?)",
                    ("t1", json.dumps({"method": "POST", "url": "https://x.test/review/list?p=1",
                                       "headers": {"Cookie": "sid=1"}, "body": '{"page":1}'}),
                     json.dumps({"Content-Type": "application/json"}),
                     b'{"total":719}', 42, None, None))
    repo.db.commit()
    tools = {t.name: t for t in make_case_tools(repo, ws, RangersConfig())}
    yield repo, ws, tools
    repo.close()


def test_traffic_list_and_annotate(case):
    repo, ws, tools = case
    listed = tools["traffic_list"].invoke({"query": "review", "limit": 5})
    assert listed["count"] == 1
    assert listed["traffic"][0]["id"] == "t1" and listed["traffic"][0]["status"] == 200

    assert tools["traffic_annotate"].invoke({"traffic_id": "t1", "note": "越权-步骤一"})["ok"]
    assert tools["traffic_list"].invoke({})["traffic"][0]["note"] == "越权-步骤一"


def test_present_traffic_card_sends_to_repeater(case):
    repo, ws, tools = case
    result = tools["present_card"].invoke({"kind": "traffic", "title": "越权读取评课记录",
                                           "ref": "t1", "to_repeater": True})
    assert result["ok"] and result["card"]["kind"] == "traffic"
    assert result["card"]["sent_to_repeater"] is True
    tabs = json.loads((ws / "repeaters.json").read_text(encoding="utf-8"))
    assert tabs and tabs[-1]["name"] == "越权读取评课记录"
    assert "POST /review/list?p=1 HTTP/1.1" in tabs[-1]["raw"]


def test_finding_traffic_link(case):
    repo, ws, tools = case
    fid = repo.add_finding("未授权读取评课记录", "auth", evidence=[])
    out = tools["finding_traffic_link"].invoke({
        "finding_id": fid,
        "links": [{"traffic_id": "t1", "step": 1, "note": "匿名 POST"}]})
    assert out["ok"] and out["linked"] == ["t1"]
    row = repo.db.execute("SELECT step,note FROM finding_traffic WHERE finding_id=?",
                          (fid,)).fetchone()
    assert row["step"] == 1 and row["note"] == "匿名 POST"
