import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import pytest

from rangers.config import RangersConfig
from rangers.core.state import StateRepo
from rangers.core.validation import evaluate
from rangers.tools.http_client import send
from rangers.tools.sessions import create_session


@pytest.fixture(autouse=True)
def local_lab_bypasses_environment_proxy(monkeypatch):
    existing = os.environ.get("no_proxy", os.environ.get("NO_PROXY", ""))
    bypass = ",".join(filter(None, (existing, "127.0.0.1", "localhost")))
    monkeypatch.setenv("NO_PROXY", bypass)
    monkeypatch.setenv("no_proxy", bypass)


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        identity = self.headers.get("Cookie", "").removeprefix("sid=") or None
        headers = {}
        status = 200
        if parsed.path == "/login":
            identity = query["user"][0]
            headers["Set-Cookie"] = f"sid={identity}; Path=/"
            result = {"identity": identity}
        elif parsed.path == "/identity":
            result = {"identity": identity}
        elif parsed.path in ("/object", "/policy"):
            result = {"id": "obj-1", "owner": "alice", "visibility": query.get("visibility", ["private"])[0], "secret": "local-only"}
        elif parsed.path == "/sql":
            with sqlite3.connect(":memory:") as conn:
                conn.create_function("SLEEP", 1, lambda duration: time.sleep(float(duration)) or 1)
                conn.execute("CREATE TABLE item (value TEXT)")
                conn.execute("INSERT INTO item VALUES ('local-value')")
                try:
                    values = conn.execute("SELECT value FROM item WHERE " + query.get("filter", ["1"])[0]).fetchall()
                    result = {"rows": [v[0] for v in values]}
                except sqlite3.Error as exc:
                    status, result = 500, {"error": "sqlite3.OperationalError: " + str(exc)}
        elif parsed.path == "/balance":
            identifier = query.get("id", ["1"])[0]
            result = {"id": identifier, "amount": self.server.balances.get(identifier, 10)}
        elif parsed.path == "/ssrf":
            callback = query.get("callback", [""])[0]
            if urlsplit(callback).hostname != "127.0.0.1":
                status, result = 400, {"error": "local callbacks only"}
            else:
                with httpx.Client(trust_env=False) as client:
                    client.get(callback)
                result = {"queued": True}
        else:
            result = {"lab": True}
        body = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        self.server.balances[payload["id"]] = payload["amount"]
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def local_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    server.balances = {}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def prepare(repo, origin):
    parsed = urlsplit(origin)
    repo.create_run(origin)
    repo.add_scope_origin("http", "127.0.0.1", parsed.port)


def test_real_paired_boolean_and_timing_sql(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    cfg = RangersConfig()
    with local_lab() as origin:
        prepare(repo, origin)
        def probe(value):
            return send(repo, tmp_path, cfg, "GET", origin + "/sql?filter=" + quote(value, safe=""))["traffic_id"]
        reference = probe("1")
        fid = repo.add_finding("boolean SQLi", "sqli")
        pairs = [[probe("1 AND 1=1"), probe("1 AND 1=2")] for _ in range(3)]
        assert evaluate(repo, fid, "sql-boolean", {"pairs": pairs, "result_pointer": "/rows", "parameter": "filter", "location": "query", "control_value": "1 AND 1=1", "probe_value": "1 AND 1=2", "reference_traffic": reference})["status"] == "confirmed"
        timed = repo.add_finding("timing SQLi", "sqli")
        pairs = [[probe("SLEEP(0)"), probe("SLEEP(1)")] for _ in range(3)]
        assert evaluate(repo, timed, "sql-time", {"pairs": pairs, "delay_ms": 1000, "parameter": "filter", "location": "query", "control_value": "SLEEP(0)", "probe_value": "SLEEP(1)"})["status"] == "confirmed"
    repo.close()


def test_real_private_idor_and_public_negative(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    cfg = RangersConfig()
    with local_lab() as origin:
        prepare(repo, origin)
        identities = {}
        for name in ("alice", "bob"):
            create_session(repo, name, name)
            send(repo, tmp_path, cfg, "GET", origin + "/login?user=" + name, session=name)
            identities[name] = send(repo, tmp_path, cfg, "GET", origin + "/identity", session=name)["traffic_id"]
        pairs = [[send(repo, tmp_path, cfg, "GET", origin + "/object", session=name)["traffic_id"] for name in ("alice", "bob")] for _ in range(2)]
        evidence = {"pairs": pairs, "owner_pointer": "/owner", "resource_pointer": "/id", "policy_pointer": "/visibility", "identity_traffic": identities}
        for visibility, expected in (("private", "confirmed"), ("public", "rejected")):
            evidence["policy_traffic"] = send(repo, tmp_path, cfg, "GET", origin + "/policy?visibility=" + visibility, session="alice")["traffic_id"]
            fid = repo.add_finding(visibility + " object", "idor")
            assert evaluate(repo, fid, "object-access", evidence)["status"] == expected
    repo.close()


def test_real_poc_oast_callback(tmp_path):
    from rangers.tools.oast import LocalOast
    repo = StateRepo(tmp_path / "s.sqlite")
    receiver = LocalOast(repo, tmp_path)
    try:
        with local_lab() as origin:
            prepare(repo, origin)
            issued = receiver.issue()
            response = send(repo, tmp_path, RangersConfig(), "GET", origin + "/ssrf?callback=" + quote(issued["url"], safe=""))
            result = receiver.associate(issued["token"], response["traffic_id"])
            assert result["correlated"] and len(result["callbacks"]) == 1
    finally:
        receiver.close()
        repo.close()


def test_real_business_state_read_proof(tmp_path):
    repo = StateRepo(tmp_path / "s.sqlite")
    cfg = RangersConfig()
    with local_lab() as origin:
        prepare(repo, origin)
        repo.grant_approval("P2", "domain testing", uses=2)
        pairs, writes = [], []
        for identifier in ("1", "2"):
            before = send(repo, tmp_path, cfg, "GET", origin + "/balance?id=" + identifier)["traffic_id"]
            writes.append(send(repo, tmp_path, cfg, "POST", origin + "/balance", body=json.dumps({"id": identifier, "amount": -1}), headers={"Content-Type": "application/json"}, purpose="domain testing")["traffic_id"])
            after = send(repo, tmp_path, cfg, "GET", origin + "/balance?id=" + identifier)["traffic_id"]
            pairs.append([before, after])
        fid = repo.add_finding("negative persisted balance", "business-logic")
        assert evaluate(repo, fid, "state-read", {"pairs": pairs, "mutation_traffic": writes,
                                                 "state_pointer": "/amount", "resource_pointer": "/id", "invariant": "nonnegative"})["status"] == "confirmed"
    repo.close()
