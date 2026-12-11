"""真联网验证脚本: CVE 联网后端 (CIRCL + NVD + 缓存) 端到端。

测试套件里的 CVE 用例全是 mock, 这个脚本真出网跑一遍, 用来确认:
  1. CveDb().analyze_product / search_text 有命中, 缓存文件生成
  2. 断网 (坏代理) 时降级返回空且不污染缓存
  3. surface.run_cve (cve-001) 整链: technology 节点 → 联网命中 → 事件/黑板落库

用法:
  .venv\\Scripts\\python.exe tools/verify_cve_online.py
返回码 0 = 全部通过; 网络不可达时会明确报出失败项 (而非静默通过)。
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rangers.config import RangersConfig                 # noqa: E402
from rangers.core import dag                              # noqa: E402
from rangers.core.state import StateRepo                  # noqa: E402
from rangers.graph.nodes import RangersApp                # noqa: E402
from rangers.tools.cve import CveDb                       # noqa: E402

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}")
    if not ok:
        FAILURES.append(label)


def verify_direct_api(tmp: Path) -> None:
    print("[1] CveDb 直接查询 (真出网)")
    cache = tmp / "cache.sqlite"
    db = CveDb(db_path=None, proxy=None, cache_path=cache)
    print(f"  backend mode = {db.mode}")
    hits = db.analyze_product("nginx", "1.18.0", limit=10)
    check("analyze_product('nginx','1.18.0') 有命中", bool(hits), f"{len(hits)} 条")
    check("命中带 CVSS", any(h.score for h in hits))
    check("缓存文件已生成", cache.is_file(), str(cache.stat().st_size) + " bytes"
          if cache.is_file() else "缺失")
    text = db.search_text("nginx resolver", limit=10)
    check("search_text('nginx resolver') 有命中", bool(text), f"{len(text)} 条")
    check("版本过滤: 不受影响的旧 CVE 已排除",
          not any(h.cve_id == "CVE-2016-0746" for h in hits),
          "CVE-2016-0746 只影响 ≤1.8.0")
    # 缓存命中: 第二个实例不再发请求 (同一 cache_path)
    db2 = CveDb(db_path=None, proxy=None, cache_path=cache)
    again = db2.analyze_product("nginx", "1.18.0", limit=10)
    check("缓存命中结果一致", {h.cve_id for h in again} == {h.cve_id for h in hits})
    db.close()
    db2.close()


def verify_offline_degrades(tmp: Path) -> None:
    print("[2] 断网降级 (代理指向黑洞端口 127.0.0.1:9)")
    cache = tmp / "offline.sqlite"
    db = CveDb(db_path=None, proxy="http://127.0.0.1:9", cache_path=cache)
    hits = db.analyze_product("nginx", "1.18.0")
    check("断网返回空且不抛异常", hits == [], f"{len(hits)} 条")
    import sqlite3
    rows = sqlite3.connect(cache).execute("SELECT COUNT(*) FROM cve_cache").fetchone()[0]
    check("断网空结果未写入缓存", rows == 0, f"缓存条目 {rows}")
    db.close()


def verify_surface_chain(tmp: Path) -> None:
    print("[3] surface cve-001 整链 (technology 节点 → 联网 CVE)")
    work = tmp / "ws"
    work.mkdir(parents=True, exist_ok=True)
    repo = StateRepo(work / "state.sqlite")
    repo.seed_stage_tasks(dag.TASK_SPECS)
    repo.add_surface_node("nginx", "technology", attrs={"name": "nginx", "version": "1.18.0"})
    repo.add_surface_node("apache", "technology",
                          attrs={"name": "Apache HTTP Server", "version": "2.4.49"})
    repo.add_surface_node("cn", "technology",
                          attrs={"name": "深信服下一代防火墙-ngaf", "version": "8.0.1"})
    app = RangersApp(repo, work, RangersConfig())
    app._build_llm = lambda role: None                # cve 能力确定性强, 不需要 LLM
    result = app._run_one_task("cve-001")
    check("cve-001 执行完成", result.get("done") == "done", str(result.get("summary", ""))[:80])

    events = repo.list_events(kind="cve.hits")
    check("cve.hits 事件已落库", bool(events))
    if events:
        payload = json.loads(events[0]["payload_json"])
        by_product: dict[str, int] = {}
        for hit in payload["hits"]:
            by_product[hit["product"]] = by_product.get(hit["product"], 0) + 1
        print(f"      backend={payload.get('backend')} total={payload.get('total')} {by_product}")
        check("后端为联网", payload.get("backend") == "online")
        check("nginx 1.18.0 有命中", by_product.get("nginx", 0) > 0)
        check("Apache 2.4.49 有命中", by_product.get("Apache HTTP Server", 0) > 0)
        check("有公开 PoC 的命中已标记",
              any(h["public_poc"] for h in payload["hits"]))
    notes = [dict(b) for b in repo.list_blackboard() if dict(b).get("kind") == "cve"]
    check("黑板写入 PoC 提示", bool(notes), f"{len(notes)} 条")
    repo.close()


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="rangers-cve-verify-"))
    try:
        verify_direct_api(tmp)
        verify_offline_degrades(tmp)
        verify_surface_chain(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    if FAILURES:
        print(f"结果: {len(FAILURES)} 项失败 -> {FAILURES}")
        return 1
    print("结果: 全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
