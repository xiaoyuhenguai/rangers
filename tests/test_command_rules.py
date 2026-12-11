"""命令拦截规则: 默认拦"不可逆"的, 可增删启停, 命中要说明理由。"""
from __future__ import annotations

import pytest

from rangers.core import command_rules as cr


@pytest.fixture(autouse=True)
def temp_store(tmp_path, monkeypatch):
    monkeypatch.setenv("RANGERS_HOME", str(tmp_path / "home"))


def test_default_rules_block_destructive_commands():
    assert "递归强制删除" in cr.check("rm -rf /")["rule"]["name"]
    assert "格式化" in cr.check("mkfs.ext4 /dev/sdb1")["rule"]["name"]
    assert "SQL DROP" in cr.check('mysql -e "DROP TABLE users"')["rule"]["name"]
    assert "关机" in cr.check("shutdown -h now")["rule"]["name"]


def test_normal_pentest_commands_are_allowed():
    for command in ("curl -X DELETE http://t/api/user/1",
                    "sqlmap -u http://t/?id=1 --batch",
                    "ffuf -u http://t/FUZZ -w w.txt",
                    "python -c 'print(1)'"):
        assert cr.check(command)["allowed"] is True, command


def test_delete_endpoint_rule_is_off_by_default_but_can_be_enabled():
    command = "curl http://t/api/delete?id=1"
    assert cr.check(command)["allowed"] is True
    cr.upsert({"id": "builtin-delete-endpoint", "enabled": True})
    assert cr.check(command)["allowed"] is False


def test_rule_can_be_disabled_and_reenabled():
    cr.upsert({"id": "builtin-mkfs", "enabled": False})
    assert cr.check("mkfs /dev/sdb")["allowed"] is True
    cr.upsert({"id": "builtin-mkfs", "enabled": True})
    assert cr.check("mkfs /dev/sdb")["allowed"] is False


def test_custom_rule_with_priority_wins():
    cr.upsert({"id": "user-1", "name": "禁打生产域名", "pattern": r"prod\.corp",
               "priority": 200, "note": "生产环境只读"})
    verdict = cr.check("curl http://prod.corp/api")
    assert verdict["allowed"] is False and verdict["rule"]["id"] == "user-1"


def test_invalid_regex_is_rejected():
    with pytest.raises(ValueError):
        cr.upsert({"id": "bad", "name": "坏正则", "pattern": "(["})
    with pytest.raises(ValueError):
        cr.upsert({"id": "empty", "name": "", "pattern": "x"})


def test_delete_rule(tmp_path):
    cr.upsert({"id": "user-2", "name": "临时", "pattern": r"xxyy", "priority": 70})
    assert cr.check("xxyy")["allowed"] is False
    assert cr.delete("user-2") is True
    assert cr.check("xxyy")["allowed"] is True
    assert cr.delete("user-2") is False


def test_shell_reports_blocked_rule(tmp_path):
    from rangers.tools import shell

    out = shell.run_shell(tmp_path, "rm -rf /")
    assert out["ok"] is False
    assert "递归强制删除" in out["error"]
    assert out["blocked_by"]["id"] == "builtin-rm-rf"
