from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from pathlib import Path

from rangers.core.requests import parse_raw
from rangers.core.traffic import persist_exchange, register_request


def _decode_field(elem):
    if elem is None or elem.text is None:
        return None
    return base64.b64decode(elem.text.strip(), validate=True) if elem.get("base64", "").lower() == "true" else elem.text.encode("utf-8")


def import_burp(repo, ws: Path, path: Path) -> int:
    count = 0
    for item in ET.parse(path).getroot().iter("item"):
        raw = _decode_field(item.find("request"))
        if raw is None:
            repo.add_event("traffic.import-missing", {"format": "burp", "reason": "request missing"})
            continue
        request = parse_raw(raw, item.findtext("url"))
        response = _decode_field(item.find("response"))
        status, headers, body = None, (), None
        if response is not None:
            sep = b"\r\n\r\n" if b"\r\n\r\n" in response else b"\n\n"
            head, separator, body = response.partition(sep)
            lines = head.decode("latin-1").splitlines()
            status = int(lines[0].split()[1])
            headers = tuple((k, v.lstrip()) for line in lines[1:] if ":" in line for k, v in [line.split(":", 1)])
            if not separator:
                body = None
        tid = persist_exchange(repo, ws, request, status=status, response_headers=headers, response_body=body,
                               raw_request=raw, raw_response=response, source="burp", trusted=0)
        register_request(repo, request, tid)
        count += 1
    repo.add_event("traffic.import", {"format": "burp", "count": count, "file": str(path)})
    return count
