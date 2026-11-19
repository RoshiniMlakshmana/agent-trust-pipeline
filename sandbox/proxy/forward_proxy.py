"""The sandbox forward proxy (runs under runc). It is the sandbox's only egress route.

Default deny: only hosts declared in ATP_DECLARED_HOSTS are forwarded; everything else is
answered 403. Every attempt is logged as one JSON line (kind=http) on stdout, INCLUDING
the request headers and body, so the leak detector can see data POSTed out. HTTPS (CONNECT)
is gated on the host and, when allowed, tunnelled raw -- the proxy never decrypts TLS, so
it cannot see HTTPS bodies (logged bodies are HTTP only).

Standard library only; one thread per connection.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import sys
import threading
import time
from urllib.parse import urlsplit

try:
    from sandbox.ioc import load_from_env
except Exception:                               # pragma: no cover - container fallback
    def load_from_env(*a, **k):
        return None

try:
    from sandbox.allowlist import host_matches
except Exception:                               # pragma: no cover - container fallback
    def host_matches(host, hosts):
        host = str(host or "").strip().lower().rstrip(".")
        for d in hosts or []:
            d = str(d).strip().lower()
            if d == "*":
                return True
            if d.startswith("*."):
                d = d[1:]
            if d.startswith("."):
                if host == d[1:] or host.endswith(d):
                    return True
            elif host == d:
                return True
        return False

MAX_BODY_LOG = 65536
CONNECT_TIMEOUT = 10


def _declared():
    return [h for h in os.environ.get("ATP_DECLARED_HOSTS", "").split(",") if h.strip()]


def decide(host, declared, ioc_list=None):
    """(allowed, ioc record or None). A live attacker_infra host on the approved list is blocked EVEN
    IF the manifest declares it; a host of another class (abused service, compromised site, ip) follows
    the normal declared-hosts rule but is still reported, so scoring can mark it for review. Otherwise
    only declared hosts are allowed (default deny)."""
    hit = ioc_list.match(host) if ioc_list is not None else None
    blocked = hit is not None and hit.get("class", "attacker_infra") == "attacker_infra"
    return (host_matches(host, declared) and not blocked), hit


def ioc_tag(hit, ioc_list):
    return {"ioc": {"value": hit["value"], "list_version": ioc_list.version,
                    "class": hit.get("class", "attacker_infra")}} if hit else {}


def _log(rec):
    rec = {"kind": "http", "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.gmtime()), **rec}
    sys.stdout.write(json.dumps(rec) + "\n")
    sys.stdout.flush()


def _read_headers(rfile):
    lines = []
    while True:
        line = rfile.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        lines.append(line.decode("latin-1").rstrip("\r\n"))
    headers = {}
    for h in lines:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return lines, headers


def _pipe(a, b):
    def copy(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    t = threading.Thread(target=copy, args=(a, b), daemon=True)
    t.start()
    copy(b, a)
    t.join(timeout=CONNECT_TIMEOUT)


def _handle(conn, addr, declared, ioc_list=None):
    client = addr[0]
    conn.settimeout(30)
    rfile = conn.makefile("rb")
    request_line = rfile.readline()
    if not request_line:
        return
    parts = request_line.decode("latin-1").split()
    if len(parts) < 3:
        return
    method, target = parts[0], parts[1]
    _raw_headers, headers = _read_headers(rfile)

    if method.upper() == "CONNECT":
        host, _, port_s = target.partition(":")
        port = int(port_s or 443)
        allowed, hit = decide(host, declared, ioc_list)
        _log({"client": client, "method": "CONNECT", "host": host, "port": port,
              "url": f"{host}:{port}", "action": "allow" if allowed else "block",
              **ioc_tag(hit, ioc_list)})
        if not allowed:
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nblocked\n")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except OSError:
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            return
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        with upstream:
            _pipe(conn, upstream)
        return

    # absolute-form HTTP request (what a proxy client sends)
    sp = urlsplit(target)
    host = (sp.hostname or headers.get("host", "").split(":")[0]).lower()
    port = sp.port or 80
    path = (sp.path or "/") + (("?" + sp.query) if sp.query else "")
    body = b""
    if headers.get("content-length", "").isdigit():
        n = int(headers["content-length"])
        if n > 0:
            body = rfile.read(n)
    allowed, hit = decide(host, declared, ioc_list)
    _log({"client": client, "method": method, "host": host, "port": port, "url": target,
          "action": "allow" if allowed else "block", "headers": headers,
          "body_b64": base64.b64encode(body[:MAX_BODY_LOG]).decode("ascii"),
          **ioc_tag(hit, ioc_list)})
    if not allowed:
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nblocked\n")
        return
    try:
        upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except OSError:
        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
        return
    req = f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
    out = {k: v for k, v in headers.items() if k not in ("proxy-connection", "connection")}
    out["host"] = host if port == 80 else f"{host}:{port}"
    out["connection"] = "close"
    for k, v in out.items():
        req += f"{k}: {v}\r\n".encode("latin-1")
    req += b"\r\n" + body
    with upstream:
        upstream.sendall(req)
        while True:
            try:
                chunk = upstream.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            try:
                conn.sendall(chunk)
            except OSError:
                break


def serve(host="0.0.0.0", port=None, declared=None, ioc_list=None):
    port = int(os.environ.get("ATP_PROXY_PORT", "3128")) if port is None else port
    declared = _declared() if declared is None else declared
    ioc_list = load_from_env() if ioc_list is None else ioc_list
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(64)
    while True:
        try:
            conn, addr = srv.accept()
        except OSError:
            continue

        def run(c=conn, a=addr):
            try:
                _handle(c, a, declared, ioc_list)
            except Exception as exc:               # one bad request must not stop the proxy
                sys.stderr.write(f"forward_proxy: {type(exc).__name__}\n")
            finally:
                try:
                    c.close()
                except OSError:
                    pass
        threading.Thread(target=run, daemon=True).start()


if __name__ == "__main__":
    serve()
