"""dbfingerprint 的测试: 正例(报错/版本回显)、噪音负例、冲突留痕、方言表完整性。

噪音负例是这里最重要的一类断言 —— 指纹模块最大的危害不是漏判, 而是**瞎判**:
把"文章里出现 oracle 一词"或"x-powered-by: PHP"当成数据库确认, 后面就会用错方言打半天。
"""

import pytest

from rangers.tools.dbfingerprint import (
    DBMS_PRIORITY,
    DBMS_UNKNOWN,
    DIALECTS,
    REQUIRED_DIALECT_KEYS,
    dialect_for,
    fingerprint,
    render,
    time_pair,
)

# --------------------------------------------------------------------------------------
# 正例: 报错文案 → high
# --------------------------------------------------------------------------------------
def test_mysql_error_is_high():
    fp = fingerprint(texts=[
        "You have an error in your SQL syntax; check the manual that corresponds to your "
        "MySQL server version for the right syntax to use near ''1''' at line 1"])
    assert fp.dbms == "mysql"
    assert fp.confidence == "high"
    assert fp.source == "error"
    assert len(fp.signals) >= 1


def test_mysql_exception_is_high():
    fp = fingerprint(texts=["PHP Fatal error: Uncaught PDOException: MySqlException: "
                            "Duplicate entry '1' for key 'PRIMARY'"])
    assert (fp.dbms, fp.confidence) == ("mysql", "high")


def test_postgres_error_is_high():
    fp = fingerprint(texts=[
        'pg_query(): Query failed: ERROR: unterminated quoted string at or near "\'" '
        "LINE 1: SELECT * FROM t WHERE id = '"])
    assert (fp.dbms, fp.confidence) == ("postgresql", "high")
    assert fp.source == "error"


def test_postgres_invalid_input_syntax_is_high():
    fp = fingerprint(texts=["PostgreSQL 查询失败: ERROR: invalid input syntax for type integer: "
                            "\"version()\""])
    assert (fp.dbms, fp.confidence) == ("postgresql", "high")


def test_mssql_error_is_high():
    fp = fingerprint(texts=["Microsoft OLE DB Provider for SQL Server error '80040e14' "
                            "Unclosed quotation mark after the character string ''."])
    assert (fp.dbms, fp.confidence) == ("mssql", "high")


def test_mssql_sqlexception_is_high_but_mysql_exception_is_not_mssql():
    fp = fingerprint(texts=["System.Data.SqlClient.SqlException: Incorrect syntax near '='" ])
    assert (fp.dbms, fp.confidence) == ("mssql", "high")
    # MySqlException 不能被 (?<!My) 规则吸到 MSSQL
    fp2 = fingerprint(texts=["MySqlException: near '='" ])
    assert fp2.dbms == "mysql"


def test_oracle_error_code_is_high():
    fp = fingerprint(texts=["ORA-01756: quoted string not properly terminated"])
    assert (fp.dbms, fp.confidence) == ("oracle", "high")
    assert "ORA-01756" in fp.signals[0]


def test_sqlite_error_is_high():
    fp = fingerprint(texts=['sqlite3.OperationalError: near "1": syntax error'])
    assert (fp.dbms, fp.confidence) == ("sqlite", "high")


def test_sqlite_error_class_and_sql_logic_error():
    fp = fingerprint(texts=["SQLite3::query(): Unable to prepare statement: 1, SQL logic error"])
    assert (fp.dbms, fp.confidence) == ("sqlite", "high")


# --------------------------------------------------------------------------------------
# 正例: 版本回显
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("text, dbms, confidence", [
    ("8.0.35", "mysql", "medium"),                       # 裸版本号: 只到 medium
    ("PostgreSQL 16.1", "postgresql", "high"),
    ("Microsoft SQL Server 2019", "mssql", "high"),
    ("Oracle Database 19c", "oracle", "high"),
    ("SQLite3 3.45.1", "sqlite", "high"),
    ("3.45.1", "sqlite", "medium"),                      # 裸版本号: 只到 medium
])
def test_version_echo(text, dbms, confidence):
    fp = fingerprint(texts=[text])
    assert fp.dbms == dbms
    assert fp.confidence == confidence, "裸版本号不得给 high(形态可被其它软件复用)"
    assert fp.version, "命中版本类证据时应带出版本号"


def test_version_number_extracted_for_cve_correlation():
    fp = fingerprint(texts=["Server: unknown\nnginx\nMySQL 8.0.35-community"])
    assert fp.dbms == "mysql"
    assert fp.version == "8.0.35"


# --------------------------------------------------------------------------------------
# 噪音负例(最重要): 没有证据就不许判
# --------------------------------------------------------------------------------------
def test_no_evidence_at_all():
    fp = fingerprint()
    assert fp.dbms == DBMS_UNKNOWN
    assert fp.confidence == "low"
    assert fp.signals == []
    assert fp.source == "none"
    assert fp.conflict is False
    assert fp.dialect == {}


@pytest.mark.parametrize("texts", [None, [], [""], ["", "   ", "\n"]])
def test_empty_or_blank_inputs(texts):
    fp = fingerprint(texts=texts)
    assert fp.dbms == DBMS_UNKNOWN
    assert fp.confidence == "low"
    assert fp.source == "none"


def test_plain_html_is_unknown():
    fp = fingerprint(texts=[
        "<html><head><title>Hello</title></head><body>"
        "<h1>Welcome to our site</h1><p>Nothing here.</p></body></html>"])
    assert fp.dbms == DBMS_UNKNOWN
    assert fp.confidence == "low"
    assert fp.signals == []


def test_blog_mentioning_oracle_must_not_be_confirmed():
    """正文出现 "Oracle Database 是甲骨文公司…" → 不许给 high, 要么 unknown 要么 low。"""
    fp = fingerprint(texts=["Oracle Database 是甲骨文公司开发的关系型数据库管理系统, "
                            "本教程从安装讲起, 适合初学者。"])
    assert fp.dbms != DBMS_UNKNOWN or fp.confidence == "low"
    if fp.dbms == "oracle":
        assert fp.confidence == "low"
        assert any("依据不足" in s for s in fp.signals), \
            "低置信度判定必须在 signals 里写清依据不足"
    assert fp.confidence != "high"


def test_sqlstate_alone_is_not_a_dbms_signal():
    """SQLSTATE 是所有数据库共有的形态, 单独出现不能判方言。"""
    fp = fingerprint(texts=["SQLSTATE[42000]: Syntax error or access violation"])
    assert fp.dbms == DBMS_UNKNOWN
    assert fp.confidence == "low"


def test_sqlstate_with_mysql_cooccurrence_is_evidence():
    fp = fingerprint(texts=["SQLSTATE[42000] [1045] Access denied for user 'root'@'localhost' "
                            "(using password: YES) - mysql connection failed"])
    assert (fp.dbms, fp.confidence) == ("mysql", "high")


def test_mysql_error_number_alone_is_only_medium():
    fp = fingerprint(texts=["#1062 - Duplicate entry 'admin' for key 'username'"])
    assert fp.dbms == "mysql"
    assert fp.confidence == "medium"


# --------------------------------------------------------------------------------------
# 响应头: 只能当弱证据/线索, 绝不能给 high
# --------------------------------------------------------------------------------------
def test_php_header_only_is_low_and_not_a_dbms():
    fp = fingerprint(headers={"X-Powered-By": "PHP/7.4.33"})
    assert fp.confidence == "low"
    assert fp.dbms == DBMS_UNKNOWN, "框架/运行时线索不许当成数据库确认"
    assert fp.source == "header"
    assert any("不是数据库证据" in s for s in fp.signals)
    assert fp.hints and any("PHP" in h for h in fp.hints)


def test_session_cookie_headers_are_hints_only():
    fp = fingerprint(headers={"Set-Cookie": "JSESSIONID=ABC123; Path=/",
                              "Server": "nginx"})
    assert fp.dbms == DBMS_UNKNOWN
    assert fp.confidence == "low"
    assert any("JSESSIONID" in s for s in fp.signals)
    assert fp.hints


def test_header_naming_dbms_is_low_not_high():
    fp = fingerprint(headers={"Server": "MySQL 8.0.35"})
    assert fp.dbms == "mysql"
    assert fp.confidence == "low", "响应头里的产品名是弱证据, 上限 low"


def test_header_hint_does_not_downgrade_body_evidence():
    fp = fingerprint(texts=["ORA-01756: quoted string not properly terminated"],
                     headers={"X-Powered-By": "PHP/7.4.33", "Server": "nginx"})
    assert (fp.dbms, fp.confidence) == ("oracle", "high")
    assert fp.source == "error"


# --------------------------------------------------------------------------------------
# 冲突留痕
# --------------------------------------------------------------------------------------
def test_conflicting_evidence_keeps_strongest_and_records_conflict():
    fp = fingerprint(texts=[
        "You have an error in your SQL syntax; check the manual that corresponds to your "
        "MySQL server version",
        "PostgreSQL query failed: ERROR: invalid input syntax for type integer",
    ])
    assert fp.confidence == "high"
    assert fp.dbms in ("mysql", "postgresql")
    assert fp.conflict is True
    assert any("conflict" in s for s in fp.signals), "冲突必须在 signals 里留痕"


def test_weak_rival_evidence_is_not_a_conflict():
    """弱证据(仅提及)不构成冲突, 否则每天都在报冲突。"""
    fp = fingerprint(texts=["You have an error in your SQL syntax",
                            "顺便一提, 我们也用过 Oracle 和 SQLite"])
    assert fp.dbms == "mysql"
    assert fp.confidence == "high"
    assert fp.conflict is False


# --------------------------------------------------------------------------------------
# 去重与排序
# --------------------------------------------------------------------------------------
def test_duplicate_evidence_is_deduplicated():
    one = fingerprint(texts=["You have an error in your SQL syntax"])
    many = fingerprint(texts=["You have an error in your SQL syntax"] * 5)
    assert len(many.signals) == len(one.signals) == 1


def test_signals_are_sorted_by_weight_desc():
    fp = fingerprint(texts=["ORA-01756: quoted string not properly terminated, "
                            "see the Oracle JDBC documentation"])
    weights = [int(s.rsplit("权重 ", 1)[1].rstrip(")")) for s in fp.signals]
    assert weights == sorted(weights, reverse=True)


def test_str_input_is_tolerated():
    fp = fingerprint(texts="You have an error in your SQL syntax")  # type: ignore[arg-type]
    assert fp.dbms == "mysql"


# --------------------------------------------------------------------------------------
# DIALECTS 表完整性
# --------------------------------------------------------------------------------------
def test_dialects_cover_all_five_and_share_one_key_set():
    assert set(DBMS_PRIORITY) <= set(DIALECTS)
    key_sets = {frozenset(DIALECTS[d].keys()) for d in DBMS_PRIORITY}
    assert len(key_sets) == 1, "五个方言的键集合应一致, 免得调用方按方言分支写两套代码"
    assert REQUIRED_DIALECT_KEYS <= key_sets.pop()


@pytest.mark.parametrize("dbms", DBMS_PRIORITY)
def test_dialect_fragments_are_usable(dbms):
    table = DIALECTS[dbms]
    assert "{n}" in table["sleep"], "sleep 必须带 {n} 秒数占位"
    assert table["sleep_zero"], "零延时对照是时间盲注判定的硬要求"
    assert table["sleep"] != table["sleep_zero"]
    assert table["comment"] and table["version"] and table["concat"]
    assert table["substring"] and table["boolean_and"]
    assert "{" in table["substring"] or "substr" in table["substring"]
    if dbms == "sqlite":
        # SQLite 没有经典报错注入, 这里按约定给的是**说明**而不是可拼接片段
        assert "无经典报错注入" in table["error_based"]
        assert "不要拼进 payload" in table["error_note"]
    else:
        assert "{expr}" in table["error_based"]
    for key, value in table.items():
        assert isinstance(value, str) and value.strip(), f"{dbms}.{key} 不能为空"


def test_dialect_fragments_match_real_syntax():
    assert DIALECTS["mssql"]["sleep"] == "WAITFOR DELAY '0:0:{n}'"
    assert "{n}" in DIALECTS["postgresql"]["sleep"]
    assert DIALECTS["mysql"]["comment"] == "-- -"
    assert "dbms_pipe.receive_message" in DIALECTS["oracle"]["sleep"]
    assert "randomblob" in DIALECTS["sqlite"]["sleep_note"]


# --------------------------------------------------------------------------------------
# 便捷函数
# --------------------------------------------------------------------------------------
def test_dialect_for_unknown_returns_empty_table():
    assert dialect_for("unknown") == {}
    assert dialect_for("") == {}
    assert dialect_for("MySQL")["sleep"] == "SLEEP({n})", "方言名大小写不敏感"


def test_time_pair_is_paired_and_renders_seconds():
    sleep_frag, zero_frag = time_pair("mssql", 5)
    assert sleep_frag == "WAITFOR DELAY '0:0:5'"
    assert zero_frag == DIALECTS["mssql"]["sleep_zero"]
    assert time_pair("unknown") == ("", ""), "未知方言宁可不给, 也不要用错方言"


def test_render_replaces_placeholders():
    assert render("SLEEP({n})", n=3) == "SLEEP(3)"
    assert render(DIALECTS["mysql"]["error_based"], expr="version()") == \
        "updatexml(1,concat(0x7e,version()),1)"
    assert render("SLEEP({n})") == "SLEEP({n})", "未提供的占位保持原样"
