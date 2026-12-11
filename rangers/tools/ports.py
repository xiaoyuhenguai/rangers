"""端口探测 (原创, 零依赖): TCP connect 扫描常见端口 + 轻量 banner 抓取。

设计:
- 只对**已授权目标**的已知 IP 执行; 由调用方 (任务运行/测绘面板开关) 显式触发并记审计事件;
- 默认只扫常见端口 (COMMON_PORTS), 并发 connect, 超时短, 不做半开扫描/SYN (免 root、低噪音);
- 结果写 `<out_dir>/ports.json`, 供测绘面板"端口"标签展示。

如果本机配了 nmap (rangers.toml [ext] nmap), 调用方可以优先用 nmap; 本模块不依赖任何外部工具。
"""
from __future__ import annotations

import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from rangers.core.jobs import check_job_cancelled, submit_job_work

# 常见端口 → 预期服务 (banner 识别不出来时用它兜底)
COMMON_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 873: "rsync",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5900: "vnc", 6379: "redis", 7001: "weblogic", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt", 9000: "php-fpm", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}


def _banner(sock: socket.socket, timeout: float) -> str:
    """读一点首包/欢迎语 (很多服务连上就吐 banner)。"""
    try:
        sock.settimeout(min(timeout, 1.5))
        data = sock.recv(128)
        return data.decode("utf-8", "ignore").strip().replace("\r", " ").replace("\n", " ")[:80]
    except Exception:
        return ""


def probe_port(host: str, ip: str, port: int, *, timeout: float = 1.2) -> dict | None:
    """TCP connect 探测单端口; 开放则返回 {host, ip, port, service, banner}。"""
    check_job_cancelled()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = _banner(sock, timeout)
            service = COMMON_PORTS.get(port, "unknown")
            if banner:
                low = banner.lower()
                for key, name in (("ssh", "ssh"), ("http", "http"), ("ftp", "ftp"),
                                  ("mysql", "mysql"), ("redis", "redis"), ("mongodb", "mongodb"),
                                  ("smtp", "smtp"), ("pop3", "pop3"), ("imap", "imap"),
                                  ("rdp", "rdp"), ("vnc", "vnc"), ("elastic", "elasticsearch")):
                    if key in low:
                        service = name
                        break
            return {"host": host, "ip": ip, "port": port, "service": service, "banner": banner}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan(hosts: list[tuple[str, str]], *, ports: dict[int, str] | None = None,
         timeout: float = 1.2, threads: int = 48, max_hosts: int = 60) -> list[dict]:
    """hosts = [(host, ip)]; 返回全部开放端口记录 (按 host/port 排序)。"""
    ports = ports or COMMON_PORTS
    targets = [(h, ip) for h, ip in hosts if ip][:max_hosts]
    found: list[dict] = []
    jobs = [(h, ip, p) for h, ip in targets for p in ports]
    if not jobs:
        return []
    with ThreadPoolExecutor(max_workers=min(threads, 64)) as pool:
        futures = [submit_job_work(pool, probe_port, h, ip, p, timeout=timeout) for h, ip, p in jobs]
        for fut in futures:
            check_job_cancelled()
            try:
                row = fut.result()
            except Exception:
                row = None
            if row:
                found.append(row)
    found.sort(key=lambda r: (r["host"], r["port"]))
    return found


def scan_workspace_hosts(hosts: list[tuple[str, str]], out_dir: Path, *,
                         ports: dict[int, str] | None = None, timeout: float = 1.2,
                         threads: int = 48) -> dict:
    """探测并落盘 `<out_dir>/ports.json`; 返回摘要。"""
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    rows = scan(hosts, ports=ports, timeout=timeout, threads=threads)
    doc = {"generated_at": started, "hosts": len(hosts), "open": len(rows), "ports": rows}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ports.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2),
                                        encoding="utf-8")
    return doc


def load_ports(out_dir: Path) -> list[dict]:
    path = Path(out_dir) / "ports.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    rows = data.get("ports")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
