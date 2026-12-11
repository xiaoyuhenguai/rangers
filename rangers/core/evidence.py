from __future__ import annotations

from pathlib import Path

from rangers.core.state import StateRepo


def finding_evidence_from_traffic(
    repo: StateRepo, ws: Path, traffic_ids: list[str], summary: str,
    *, probe_label: str = "probe",
) -> list[dict]:
    """Resolve ordered baseline/probe traffic into replayable finding evidence."""
    if len(traffic_ids) < 2 or len(set(traffic_ids)) != len(traffic_ids):
        raise ValueError("Provide at least two distinct traffic_ids: baseline first, probe second")
    if not summary.strip() or not probe_label.strip():
        raise ValueError("evidence_summary and probe_label must not be blank")
    workspace = ws.resolve()
    exchanges = []
    for index, tid in enumerate(traffic_ids):
        row = repo.db.execute("SELECT * FROM traffic WHERE id=?", (tid,)).fetchone()
        if row is None:
            raise ValueError(f"Traffic {tid} does not exist")
        if row["status"] is None or not row["evidence_dir"]:
            raise ValueError(f"Traffic {tid} has no completed response evidence")
        directory = (workspace / row["evidence_dir"]).resolve()
        if not directory.is_relative_to(workspace):
            raise ValueError(f"Traffic {tid} evidence is outside the workspace")
        for name in ("request.txt", "response.txt"):
            path = (directory / name).resolve()
            if not path.is_relative_to(workspace) or not path.is_file():
                raise ValueError(f"Traffic {tid} is missing workspace evidence: {name}")
        exchanges.append({
            "kind": "exchange", "label": "baseline" if index == 0 else probe_label,
            "traffic": tid, "method": row["method"], "url": row["url"],
            "status": row["status"], "evidence_dir": str(directory.relative_to(workspace)),
        })
    return exchanges + [{
        "kind": "comparison",
        "baseline": {key: exchanges[0][key] for key in ("traffic", "status", "url")},
        "probe": {key: exchanges[1][key] for key in ("traffic", "status", "url")},
        "verdict": summary.strip(),
    }]
