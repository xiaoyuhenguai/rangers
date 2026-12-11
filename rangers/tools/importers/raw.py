from __future__ import annotations

import re
from pathlib import Path

from rangers.core.requests import parse_raw
from rangers.core.traffic import persist_exchange, register_request


def import_raw(repo, ws: Path, path: Path) -> int:
    data = Path(path).read_bytes()
    blocks = re.split(br"(?m)^=== REQUEST ===[^\S\r\n]*\r?\n", data)
    count = 0
    for block in blocks:
        if not block.strip():
            continue
        request = parse_raw(block)
        tid = persist_exchange(repo, ws, request, status=None, source="raw", trusted=0, raw_request=block)
        register_request(repo, request, tid)
        count += 1
    repo.add_event("traffic.import", {"format": "raw", "count": count, "file": str(path)})
    return count
