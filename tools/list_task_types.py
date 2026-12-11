"""临时检查: 任务类型的视图声明 (tabs / needs_browser / runnable)。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from rangers.desktop import server as srv  # noqa: E402

c = TestClient(srv.create_desktop_app())
for t in c.get("/api/task-types").json():
    tabs = ",".join(t["tabs"])
    print(f"  {t['type_id']:8s} {t['title']:9s} runnable={str(t['runnable']):5s} "
          f"browser={str(t['needs_browser']):5s} tabs={tabs}")
    if not t["runnable"]:
        print(f"           entry_hint: {t['entry_hint']}")
