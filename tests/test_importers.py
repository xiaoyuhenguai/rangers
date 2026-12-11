import base64
import json

from rangers.tools.importers import import_burp, import_har, import_raw


def test_import_har(repo, workspace, tmp_path):
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://example.com/products?id=7",
                        "headers": [{"name": "Cookie", "value": "sid=1"}],
                        "queryString": [{"name": "id", "value": "7"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Server", "value": "nginx"}],
                        "content": {"text": "<html>ok</html>"},
                    },
                },
                {
                    "request": {"method": "POST", "url": "https://example.com/login",
                                "headers": [],
                                "postData": {"text": "user=a&pass=b",
                                             "params": [{"name": "user"}, {"name": "pass"}]}},
                    "response": {"status": 302, "headers": [], "content": {}},
                },
            ]
        }
    }
    path = tmp_path / "cap.har"
    path.write_text(json.dumps(har), encoding="utf-8")

    count = import_har(repo, workspace, path)
    assert count == 2
    assert repo.count_traffic() == 2
    assert repo.count_traffic(trusted=False) == 2

    params = [n["id"] for n in repo.list_surface_nodes(kind="parameter")]
    assert any(":id" in p for p in params)
    assert any(":user" in p for p in params)
    rows = repo.db.execute("SELECT url, status FROM traffic ORDER BY rowid").fetchall()
    assert rows[0]["url"].endswith("/products?id=7")
    assert rows[0]["status"] == 200


def test_import_raw(repo, workspace, tmp_path):
    raw = """=== REQUEST ===
GET https://example.com/items?page=2
Cookie: sid=abc

=== REQUEST ===
POST https://example.com/submit
Content-Type: application/json

{"x": 1}
"""
    path = tmp_path / "raw.txt"
    path.write_text(raw, encoding="utf-8")
    count = import_raw(repo, workspace, path)
    assert count == 2
    params = [n["id"] for n in repo.list_surface_nodes(kind="parameter")]
    assert any(":page" in p for p in params)
    rows = repo.db.execute("SELECT method FROM traffic").fetchall()
    assert {r["method"] for r in rows} == {"GET", "POST"}


def test_import_burp(repo, workspace, tmp_path):
    req = b"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nServer: Apache\r\nContent-Length: 2\r\n\r\nok"
    xml = f"""<?xml version="1.0"?>
<items>
  <item>
    <url><![CDATA[https://example.com/admin]]></url>
    <host ip="1.2.3.4">example.com</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[GET]]></method>
    <request base64="true"><![CDATA[{base64.b64encode(req).decode()}]]></request>
    <status><![CDATA[200]]></status>
    <response base64="true"><![CDATA[{base64.b64encode(resp).decode()}]]></response>
  </item>
</items>"""
    path = tmp_path / "burp.xml"
    path.write_text(xml, encoding="utf-8")
    count = import_burp(repo, workspace, path)
    assert count == 1
    row = repo.db.execute("SELECT * FROM traffic").fetchone()
    assert row["source"] == "burp"
    assert row["status"] == 200
    assert row["host"] == "example.com"
    assert any(":GET:/admin" in n["id"] for n in repo.list_surface_nodes(kind="route"))
