import sqlite3

from rangers.tools.cve import CveDb
from rangers.tools.fingerprint import FingerprintEngine
from rangers.tools.jsanalyze import analyze_js


def test_fingerprint_header_match():
    engine = FingerprintEngine()
    matches = engine.match_response(
        resp_headers={"Server": "nginx/1.18.0"}, body="<html></html>", url="http://x/",
    )
    nginx = next(m for m in matches if m.name == "Nginx")
    assert nginx.version == "1.18.0"
    assert "Web servers" in nginx.categories or nginx.categories


def test_fingerprint_html_and_meta():
    engine = FingerprintEngine()
    body = '<html><head><meta name="generator" content="WordPress 5.8"></head><body>wp-content</body></html>'
    matches = engine.match_response(resp_headers={}, body=body, url="http://x/blog/")
    names = {m.name for m in matches}
    assert "WordPress" in names


def test_fingerprint_analyze_persists_tech_nodes(repo, workspace):
    from rangers.tools.fingerprint import analyze
    ev = workspace / "evidence" / "ev-test"
    ev.mkdir(parents=True)
    (ev / "response.txt").write_text(
        "HTTP/1.1 200 OK\nServer: nginx/1.18.0\n\n<html></html>", encoding="utf-8")
    repo.record_traffic(method="GET", url="http://t/", host="t", path="/", status=200,
                        evidence_dir=str(ev.relative_to(workspace)))
    matches = analyze(repo, workspace)
    assert any(m.name == "Nginx" for m in matches)
    nodes = repo.list_surface_nodes(kind="technology")
    assert any("Nginx" in n["id"] for n in nodes)


def test_jsanalyze_extracts_signals():
    js = """
    var API = 'https://api.example.com/v2/orders';
    fetch('/api/orders/list?page=1');
    var accessKey = 'AKIDabcdefghijklmnop1234';
    var token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N65IiJ';
    el.innerHTML = location.hash;
    document.write(userInput);
    localStorage.setItem('auth_token', t);
    """
    result = analyze_js(js, url="http://t/static/app.js")
    assert any("api.example.com" in u for u in result["urls"])
    assert any("/api/orders/list" in p for p in result["api_paths"])
    kinds = {s["kind"] for s in result["secrets"]}
    assert "generic-secret-assign" in kinds or "jwt" in kinds
    assert "innerhtml" in result["dom_sinks"]
    assert "document-write" in result["dom_sinks"]
    assert "localStorage-token" in result["token_storage"]


def _make_fixture_vulnify(path):
    db = sqlite3.connect(path)
    db.executescript("""
    CREATE TABLE cve (cve_id TEXT PRIMARY KEY, summary TEXT);
    CREATE TABLE product (product_id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE affected_product (id INTEGER PRIMARY KEY, cve_id TEXT, product_id INTEGER);
    CREATE TABLE version_range (id INTEGER PRIMARY KEY, affected_product_id INTEGER,
        start_including TEXT, start_excluding TEXT, end_including TEXT, end_excluding TEXT,
        fixed_version TEXT, raw_text TEXT);
    CREATE TABLE cvss (id INTEGER PRIMARY KEY, cve_id TEXT, version TEXT, score REAL, severity TEXT);
    CREATE TABLE exploit (cve_id TEXT PRIMARY KEY, maturity TEXT, public_poc INTEGER);
    CREATE VIRTUAL TABLE cve_fts USING fts5(cve_id, title, summary, technical_details);
    """)
    db.execute("INSERT INTO product VALUES (1, 'nginx')")
    db.execute("INSERT INTO cve VALUES ('CVE-2021-23017', 'nginx resolver off-by-one')")
    db.execute("INSERT INTO affected_product VALUES (10, 'CVE-2021-23017', 1)")
    db.execute("INSERT INTO version_range VALUES (1, 10, '0.6.18', '', '1.20.0', '', '1.21.0', '')")
    db.execute("INSERT INTO cvss VALUES (1, 'CVE-2021-23017', '3.1', 7.7, 'HIGH')")
    db.execute("INSERT INTO exploit VALUES ('CVE-2021-23017', 'WEAPONIZED', 1)")
    db.execute("INSERT INTO cve_fts VALUES ('CVE-2021-23017', '', 'nginx resolver off-by-one', '')")
    db.commit()
    db.close()


def test_cve_db(tmp_path):
    db_path = tmp_path / "vulnify.db"
    _make_fixture_vulnify(db_path)
    db = CveDb(db_path)
    hits = db.analyze_product("nginx", "1.18.0")
    assert any(h.cve_id == "CVE-2021-23017" for h in hits)
    hit = next(h for h in hits if h.cve_id == "CVE-2021-23017")
    assert hit.severity == "HIGH"
    assert hit.public_poc is True

    excluded = db.analyze_product("nginx", "1.21.0")
    assert not any(h.cve_id == "CVE-2021-23017" for h in excluded)

    text_hits = db.search_text("nginx resolver")
    assert any(h.cve_id == "CVE-2021-23017" for h in text_hits)
    db.close()
