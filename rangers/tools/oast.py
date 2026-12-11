from __future__ import annotations

import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rangers.core.state import utcnow, new_id


class LocalOast:
    """Local-lab callback receiver; no claim of external target reachability."""
    def __init__(self, repo, ws):
        self.repo, self.ws = repo, ws
        database = str(repo.db_path)
        class Handler(BaseHTTPRequestHandler):
            def do_GET(handler):
                token = handler.path.split("?", 1)[0].strip("/")
                with sqlite3.connect(database) as conn:
                    if conn.execute("SELECT 1 FROM oast_request WHERE token=?", (token,)).fetchone() is None:
                        handler.send_error(404)
                        return
                    directory = ws / "evidence" / "oast"
                    directory.mkdir(parents=True, exist_ok=True)
                    path = directory / (new_id("callback") + ".raw")
                    path.write_bytes(handler.raw_requestline + str(handler.headers).encode("latin-1"))
                    conn.execute("INSERT INTO oast_callback (token,evidence_path,received_at) VALUES (?,?,?)", (token, str(path.relative_to(ws)), utcnow()))
                    conn.execute("UPDATE oast_request SET status='callback' WHERE token=?", (token,))
                handler.send_response(204)
                handler.end_headers()
            def log_message(handler, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def issue(self):
        token = secrets.token_urlsafe(24)
        url = f"http://127.0.0.1:{self.server.server_port}/{token}"
        self.repo.db.execute("INSERT INTO oast_request (token,callback_url) VALUES (?,?)", (token, url))
        self.repo.db.commit()
        return {"token": token, "url": url, "limitation": "Loopback receiver; only local lab targets can reach this endpoint"}

    def associate(self, token, traffic_id):
        row = self.repo.db.execute("SELECT request_json FROM request_snapshot WHERE traffic_id=?", (traffic_id,)).fetchone()
        if row is None or token not in row["request_json"]:
            # Request bodies are base64 in the structured contract.
            from rangers.core.traffic import load_request
            request = load_request(self.repo, traffic_id)
            if token.encode() not in (request.body or b""):
                raise ValueError("Callback token is absent from source request")
        self.repo.db.execute("UPDATE oast_request SET traffic_id=? WHERE token=?", (traffic_id, token))
        self.repo.db.commit()
        return self.poll(token)

    def poll(self, token):
        request = self.repo.db.execute("SELECT * FROM oast_request WHERE token=?", (token,)).fetchone()
        if request is None:
            raise ValueError("Unknown callback token")
        callbacks = [dict(r) for r in self.repo.db.execute("SELECT * FROM oast_callback WHERE token=?", (token,)).fetchall()]
        return {"token": token, "traffic_id": request["traffic_id"], "callbacks": callbacks,
                "correlated": bool(callbacks and request["traffic_id"])}

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
