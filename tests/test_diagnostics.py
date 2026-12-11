"""诊断包: 摘要不含目标数据; 完整包带日志/库且密钥打码。"""
from __future__ import annotations

import json
import zipfile

from rangers.core.diagnostics import export, render_markdown
from rangers.core.paths import DB_NAME
from rangers.core.state import StateRepo


def _ws(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "logs").mkdir()
    (ws / "logs" / "app.log").write_text("boot ok\n", encoding="utf-8")
    (ws / "rangers.toml").write_text('[llm]\napi_key = "sk-secret-123"\ncookie = "sid=abc"\n',
                                     encoding="utf-8")
    repo = StateRepo(ws / DB_NAME)
    repo.add_task("t-1", "domain", "auth-agent", "认证测试")
    fid = repo.add_finding("越权读取", "auth", evidence=[])
    repo.db.execute("UPDATE finding SET status='confirmed' WHERE id=?", (fid,))
    repo.db.commit()
    repo.close()
    return ws


def test_brief_package_has_report_only(tmp_path):
    ws = _ws(tmp_path)
    out = export(ws)
    with zipfile.ZipFile(out["path"]) as zf:
        names = zf.namelist()
        assert "report.md" in names and "report.json" in names
        assert not any(n.endswith(".sqlite") for n in names)
        data = json.loads(zf.read("report.json"))
    assert data["findings"]["total"] == 1
    assert data["tasks"]["total"] == 1
    assert data["meta"]["has_target"] in (True, False)
    assert "使用报告" in render_markdown(data)


def test_full_package_redacts_secrets(tmp_path):
    ws = _ws(tmp_path)
    out = export(ws, full=True)
    with zipfile.ZipFile(out["path"]) as zf:
        names = zf.namelist()
        assert any(n.endswith(".sqlite") for n in names)
        assert "app.log" in names
        toml = zf.read("rangers.toml.redacted").decode()
    assert "sk-secret-123" not in toml and "sid=abc" not in toml
    assert 'api_key = "***"' in toml
    assert out["receipt"] and len(out["receipt"]) == 8
