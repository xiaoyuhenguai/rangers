from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from rangers.core.paths import data_root
from rangers.core.state import StateRepo

RULES_DIR = data_root() / "fingerprints"      # [paths] data 下, 默认 <项目根>/data/fingerprints


@dataclass
class TechMatch:
    name: str
    version: str | None = None
    confidence: int = 100
    source: str = "wappalyzer"
    evidence: str = ""
    categories: list = field(default_factory=list)
    cpe: str | None = None


def _parse_pattern(value: str) -> tuple[re.Pattern | None, str | None, int]:
    """Wappalyzer pattern: 'regex\\;version:\\1\\;confidence:50'."""
    parts = value.split("\\;")
    pattern = parts[0]
    version: str | None = None
    confidence = 100
    for extra in parts[1:]:
        if extra.startswith("version:"):
            version = extra[len("version:"):]
        elif extra.startswith("confidence:"):
            try:
                confidence = int(extra[len("confidence:"):])
            except ValueError:
                pass
    try:
        return re.compile(pattern, re.IGNORECASE), version, confidence
    except re.error:
        return None, None, confidence


def _as_pattern_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


class FingerprintEngine:
    def __init__(self, rules_dir: Path = RULES_DIR):
        self.categories: dict[str, str] = {}
        self.apps: list[dict] = []
        self.hub_rules: list[dict] = []
        self._load(rules_dir)

    def _load(self, rules_dir: Path) -> None:
        cats_file = rules_dir / "categories.json"
        if cats_file.is_file():
            raw = json.loads(cats_file.read_text(encoding="utf-8"))
            self.categories = {str(k): v.get("name", str(k)) if isinstance(v, dict) else str(v)
                               for k, v in raw.items()}
        apps_file = rules_dir / "apps.json"
        if apps_file.is_file():
            raw = json.loads(apps_file.read_text(encoding="utf-8")).get("apps", {})
            self.apps = list(raw.values())
            self.app_names = list(raw.keys())
        else:
            self.app_names = []
        hub_file = rules_dir / "fingerprinthub.json"
        if hub_file.is_file():
            raw = json.loads(hub_file.read_text(encoding="utf-8"))
            self.hub_rules = raw.get("fingerprints", [])

    def match_response(
        self, *, resp_headers: dict, body: str, url: str, script_srcs: list[str] | None = None,
    ) -> list[TechMatch]:
        matches: list[TechMatch] = []
        lower_headers = {k.lower(): v for k, v in resp_headers.items()}
        cookies = lower_headers.get("set-cookie", "")
        seen: set[str] = set()

        for idx, app in enumerate(self.apps):
            name = self.app_names[idx]
            if name in seen:
                continue
            hit: TechMatch | None = None
            for header_name, patterns in (app.get("headers") or {}).items():
                value = lower_headers.get(header_name.lower())
                if value is None and header_name.lower() == "cookie":
                    value = cookies or None
                if value is None:
                    continue
                for pat in _as_pattern_list(patterns):
                    rx, ver, conf = _parse_pattern(pat)
                    if rx is None:
                        continue
                    m = rx.search(value)
                    if m:
                        version = _resolve_version(ver, m)
                        hit = TechMatch(name, version, conf, evidence=f"header {header_name}: {value[:80]}")
                        break
                if hit:
                    break
            if hit is None:
                for pat in _as_pattern_list(app.get("html")):
                    rx, ver, conf = _parse_pattern(pat)
                    if rx:
                        m = rx.search(body)
                        if m:
                            hit = TechMatch(name, _resolve_version(ver, m), conf,
                                            evidence=f"html body match: {pat[:60]}")
                            break
            if hit is None:
                meta_rules = app.get("meta") or {}
                if isinstance(meta_rules, dict):
                    for meta_name, patterns in meta_rules.items():
                        m = re.search(
                            rf'<meta[^>]+name=["\']?{re.escape(meta_name)}["\']?[^>]+content=["\']?([^"\'>]+)',
                            body, re.IGNORECASE,
                        )
                        if not m:
                            continue
                        for pat in _as_pattern_list(patterns):
                            rx, ver, conf = _parse_pattern(pat)
                            if rx is None:
                                continue
                            mm = rx.search(m.group(1))
                            if mm:
                                hit = TechMatch(name, _resolve_version(ver, mm), conf,
                                                evidence=f"meta {meta_name}={m.group(1)[:60]}")
                                break
                        if hit:
                            break
            if hit is None:
                for pat in _as_pattern_list(app.get("scriptSrc")):
                    for src in script_srcs or []:
                        if pat.lower() in src.lower():
                            hit = TechMatch(name, None, 100, evidence=f"script src: {src[:80]}")
                            break
                    if hit:
                        break
            if hit is None:
                for pat in _as_pattern_list(app.get("url")):
                    if pat.lower() in url.lower():
                        hit = TechMatch(name, None, 100, evidence=f"url contains: {pat[:60]}")
                        break
            if hit is None:
                for token, patterns in (app.get("cookies") or {}).items():
                    if re.search(rf"{re.escape(token)}=", cookies, re.IGNORECASE):
                        hit = TechMatch(name, None, 100, evidence=f"cookie: {token}")
                        break
            if hit is not None:
                hit.categories = [self.categories.get(str(c), str(c)) for c in app.get("cats", [])]
                hit.cpe = app.get("cpe")
                matches.append(hit)
                seen.add(name)

        for rule in self.hub_rules:
            name = rule.get("name")
            if not name or name in seen:
                continue
            keywords = [k for k in rule.get("keywords") or [] if k]
            if keywords and any(k.lower() in body.lower() for k in keywords):
                seen.add(name)
                matches.append(TechMatch(name, source="fingerprinthub",
                                         evidence=f"body keyword: {[k for k in keywords if k.lower() in body.lower()][0][:60]}"))
                continue
            for rx_spec in rule.get("regexes") or []:
                pattern = rx_spec.get("regex") if isinstance(rx_spec, dict) else rx_spec
                if not pattern:
                    continue
                try:
                    if re.search(pattern, body, re.IGNORECASE):
                        seen.add(name)
                        matches.append(TechMatch(name, source="fingerprinthub", evidence=f"regex: {pattern[:60]}"))
                        break
                except re.error:
                    continue
        return matches


def _resolve_version(spec: str | None, m: re.Match) -> str | None:
    if not spec:
        return None
    out = spec
    for i in range(1, len(m.groups()) + 1):
        out = out.replace(f"\\{i}", m.group(i) or "")
    out = out.replace("\\1", "")
    return out or None


def analyze(repo: StateRepo, ws: Path, engine: FingerprintEngine | None = None) -> list[TechMatch]:
    engine = engine or FingerprintEngine()
    found: dict[tuple[str, str | None], TechMatch] = {}
    script_srcs = [
        n["url"] for n in repo.list_surface_nodes(kind="file")
        if (n["attrs_json"] and '"type": "js"' in n["attrs_json"].replace("'", '"'))
    ]
    for row in repo.db.execute(
        "SELECT * FROM traffic WHERE evidence_dir IS NOT NULL ORDER BY created_at"
    ).fetchall():
        evidence = ws / row["evidence_dir"] / "response.txt"
        if not evidence.is_file():
            continue
        try:
            text = evidence.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        head, _, body = text.partition("\n\n")
        resp_headers = {}
        for line in head.splitlines()[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                resp_headers[k.strip()] = v.strip()
        for match in engine.match_response(
            resp_headers=resp_headers, body=body, url=row["url"], script_srcs=script_srcs,
        ):
            key = (match.name, match.version)
            if key not in found:
                found[key] = match

    results = list(found.values())
    for match in results:
        node_id = f"tech:{match.name}:{match.version or ''}"
        repo.add_surface_node(node_id, "technology", url=None, attrs={
            "name": match.name, "version": match.version, "confidence": match.confidence,
            "source": match.source, "evidence": match.evidence, "categories": match.categories,
            "cpe": match.cpe,
        })
    repo.add_event("fingerprint.analyze", {"technologies": len(results)})
    return results
