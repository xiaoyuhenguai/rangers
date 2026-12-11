"""本地抓包代理 (Burp 式): 把浏览器/其它工具的流量导进"流量"页。

用法: 流量页 → 启动代理 (默认 127.0.0.1:8081) → 把浏览器/系统的 HTTP 代理指过来。

能力与边界 (不吹):
- **明文 HTTP**: 完整记录请求/响应 (source=proxy), 和工具发的请求同一张表、
  同一套证据与被动检测;
- **HTTPS**: 只做 CONNECT 隧道, 记录一条 CONNECT 元信息 (主机/端口), **看不到正文**。
  要解密必须让客户端信任一张 MITM 根证书 —— 这一版不做, 不要在界面上假装能看。
- 只在 127.0.0.1 上监听 (本机使用), 不对外暴露。
"""
from __future__ import annotations

import http.client
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from rangers.core.paths import DB_NAME
from rangers.core.requests import Request
from rangers.core.state import StateRepo
from rangers.core.traffic import persist_exchange

# 逐跳头不能原样转发 (RFC 7230 6.1)
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection",
}
MAX_BODY = 8 * 1024 * 1024       # 单条正文入库上限 (超过只记前 8MB, 不影响转发)


def _read_body(handler: BaseHTTPRequestHandler) -> bytes | None:
    """读客户端请求体 (支持 Content-Length 与 chunked)。"""
    if "chunked" in (handler.headers.get("Transfer-Encoding") or "").lower():
        chunks = []
        while True:
            line = handler.rfile.readline(65536).strip()
            try:
                size = int(line.split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                handler.rfile.readline(65536)
                break
            chunks.append(handler.rfile.read(size))
            handler.rfile.read(2)          # 吃掉块尾 CRLF
        return b"".join(chunks)
    length = handler.headers.get("Content-Length")
    if length is None:
        return None
    try:
        return handler.rfile.read(int(length))
    except (ValueError, OSError):
        return None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RangersCapture/1.0"

    # ---- 明文 HTTP ----

    def _proxy(self) -> None:
        target = self.path
        if not target.lower().startswith(("http://", "https://")):
            self.send_error(400, "capture proxy expects an absolute-form request URI")
            return
        body = _read_body(self)
        parts = urlsplit(target)
        host = parts.hostname or ""
        port = parts.port or 80
        headers = [(k, v) for k, v in self.headers.items()
                   if k.lower() not in HOP_BY_HOP and k.lower() != "content-length"]
        request = Request(self.command, target, tuple(headers), body, session="proxy")
        started = time.time()
        conn = None
        status, resp_headers, kept = None, [], bytearray()
        try:
            conn = http.client.HTTPConnection(host, port, timeout=30)
            path = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
            conn.putrequest(self.command, path, skip_host=True, skip_accept_encoding=True)
            for key, value in headers:
                conn.putheader(key, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body if body is not None else None)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = list(resp.getheaders())
            declared = next((v for k, v in resp_headers if k.lower() == "content-length"), None)
            self.send_response(status)
            for key, value in resp_headers:
                if key.lower() not in {"content-length", "transfer-encoding", "connection"}:
                    self.send_header(key, value)
            if declared is not None and declared.isdigit():
                # 有明确长度: 原样转发, 边转边留证据 (大文件不占内存)
                self.send_header("Content-Length", declared)
                self.end_headers()
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    if len(kept) < MAX_BODY:
                        kept += chunk[:MAX_BODY - len(kept)]
                    self.wfile.write(chunk)
            else:
                data = resp.read()            # chunked / 无长度: 读完再回 (通常是网页)
                kept += data[:MAX_BODY]
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            self.wfile.flush()
        except (OSError, http.client.HTTPException) as exc:
            status = status or 502
            try:
                self.send_error(status if status >= 400 else 502, f"upstream error: {exc}")
            except OSError:
                pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        raw_req = (f"{self.command} {target} HTTP/1.1\r\n"
                   + "\r\n".join(f"{k}: {v}" for k, v in headers)
                   + "\r\n\r\n").encode("latin-1", "replace") + (body or b"")
        self._record(request, status=status, headers=resp_headers, body=bytes(kept),
                     elapsed_ms=int((time.time() - started) * 1000), raw_request=raw_req)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _proxy

    # ---- HTTPS: 隧道 (不解密) ----

    def do_CONNECT(self) -> None:
        host, _, port = self.path.partition(":")
        try:
            upstream = socket.create_connection((host, int(port or 443)), timeout=10)
        except OSError as exc:
            self.send_error(502, f"cannot reach {self.path}: {exc}")
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        owner: "CaptureProxy" = self.server.owner            # type: ignore[attr-defined]
        owner.record_connect(self.path)          # 立刻记一条, 不等隧道关闭 (可能几十分钟)
        self.connection.settimeout(None)
        threading.Thread(target=self._pipe, args=(upstream, self.connection), daemon=True).start()
        self._pipe(self.connection, upstream)

    @staticmethod
    def _pipe(src, dst) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            for sock in (src, dst):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    # ---- 入库 ----

    def _record(self, request: Request, *, status, headers, body: bytes | None,
                elapsed_ms, raw_request: bytes | None) -> None:
        owner: "CaptureProxy" = self.server.owner            # type: ignore[attr-defined]
        owner.record_exchange(request, status=status, headers=headers, body=body,
                              elapsed_ms=elapsed_ms, raw_request=raw_request)

    def log_message(self, fmt, *args):        # 不往 stderr 刷屏
        return


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    owner = None            # type: ignore[assignment]  # handler 通过它回写流量


class CaptureProxy:
    """进程级单例: 一个端口, 一个目标工作区 (切任务时先停再起)。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self.ws = None
        self.host = "127.0.0.1"
        self.port = 0
        self.captured = 0
        self.error = ""
        self.started_at = 0.0

    def status(self) -> dict:
        return {"running": self._server is not None, "host": self.host,
                "port": self.port, "ws": str(self.ws) if self.ws else None,
                "captured": self.captured, "error": self.error,
                "started_at": self.started_at or None}

    # ---- 启停 ----

    def start(self, ws, port: int = 8081, host: str = "127.0.0.1") -> dict:
        with self._lock:
            self._stop_locked()
            try:
                server = _Server((host, int(port)), _Handler)
            except OSError as exc:
                self.error = f"端口 {port} 不可用: {exc}"
                return {"ok": False, "error": self.error, **self.status()}
            server.owner = self
            self._server = server
            self.ws = ws
            self.host = host
            # port=0 时取系统分配的端口 (测试用), 否则就是传入值
            self.port = int(server.server_address[1])
            self.captured, self.error, self.started_at = 0, "", time.time()
            self._thread = threading.Thread(target=server.serve_forever,
                                            kwargs={"poll_interval": 0.2}, daemon=True)
            self._thread.start()
            return {"ok": True, **self.status()}

    def stop(self) -> dict:
        with self._lock:
            self._stop_locked()
            return {"ok": True, **self.status()}

    def _stop_locked(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        self.port = 0

    # ---- 记录 ----

    def record_exchange(self, request: Request, *, status, headers, body: bytes | None,
                        elapsed_ms, raw_request: bytes | None) -> None:
        ws = self.ws
        if ws is None:
            return
        try:
            repo = StateRepo(ws / DB_NAME)
            try:
                persist_exchange(repo, ws, request, status=status,
                                 response_headers=headers or [], response_body=body,
                                 source="proxy", elapsed_ms=elapsed_ms,
                                 raw_request=raw_request, raw_response=None)
            finally:
                repo.close()
            with self._lock:
                self.captured += 1
        except Exception as exc:                  # 记录失败绝不阻断转发
            self.error = f"{type(exc).__name__}: {exc}"[:300]

    def record_connect(self, host_port: str) -> None:
        """HTTPS 隧道只留一条元信息 (没有正文, 也不建空证据目录)。"""
        ws = self.ws
        host = host_port.partition(":")[0]
        if ws is None or not host:
            return
        try:
            repo = StateRepo(ws / DB_NAME)
            try:
                repo.record_traffic(method="CONNECT", url=f"https://{host_port}",
                                    host=host, path="/", status=200, source="proxy")
            finally:
                repo.close()
            with self._lock:
                self.captured += 1
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"[:300]


CAPTURE = CaptureProxy()
