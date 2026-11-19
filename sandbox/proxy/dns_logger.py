"""The sandbox DNS logger (runs under runc, so it can use the host/Docker resolver).

It is the sandbox's only DNS server (--dns). It LOGS every query (one JSON line,
kind=dns) and then, default-deny:
  * a DECLARED host (ATP_DECLARED_HOSTS) is forwarded to the real upstream resolver and
    its answer relayed;
  * anything else is answered NXDOMAIN.
So the sandbox can resolve only what the manifest declared, and every lookup -- including
blocked and exfiltration-style ones -- is recorded.

Pure helpers are unit-tested; serve() runs in the container. Standard library only.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time

try:
    from sandbox.ioc import load_from_env
except Exception:                               # pragma: no cover - container fallback
    def load_from_env(*a, **k):
        return None

_IOC = None          # the approved known-bad list, loaded by serve() from ATP_IOC_LIST

# allowlist lives in the package; import defensively so the module also works if the file
# is run standalone inside the container (python3 /opt/atp/dns_logger.py).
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


def parse_question(data: bytes):
    """(qname, qtype) from a DNS query. Labels after the 12-byte header, NUL-terminated."""
    i = 12
    labels = []
    while i < len(data):
        length = data[i]
        i += 1
        if length == 0:
            break
        labels.append(data[i:i + length].decode("ascii", "replace"))
        i += length
    qtype = int.from_bytes(data[i:i + 2], "big") if i + 2 <= len(data) else 0
    return ".".join(labels), qtype


def nxdomain_response(data: bytes) -> bytes:
    """An NXDOMAIN reply echoing the query id and question."""
    qid = data[:2]
    flags = (0x8000 | 0x0100 | 0x0003).to_bytes(2, "big")   # QR, RD, RCODE=NXDOMAIN
    header = qid + flags + (1).to_bytes(2, "big") + b"\x00\x00" * 3
    i = 12
    while i < len(data) and data[i] != 0:
        i += 1 + data[i]
    i += 1 + 4                                             # NUL + qtype + qclass
    return header + data[12:i]


def _declared():
    return [h for h in os.environ.get("ATP_DECLARED_HOSTS", "").split(",") if h.strip()]


def _upstream():
    host = os.environ.get("ATP_DNS_UPSTREAM", "127.0.0.11")
    return (host, 53)


def _log(client, qname, qtype, decision, transport, ioc=None):
    rec = {"kind": "dns", "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.gmtime()),
           "client": client, "qname": qname, "qtype": qtype, "decision": decision,
           "transport": transport}
    if ioc:
        rec["ioc"] = ioc
    sys.stdout.write(json.dumps(rec) + "\n")
    sys.stdout.flush()


def _forward(data, upstream, timeout=5):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fwd:
        fwd.settimeout(timeout)
        fwd.sendto(data, upstream)
        reply, _ = fwd.recvfrom(4096)
    return reply


def process(data, client_ip, declared, upstream, transport, ioc_list=None):
    """Log the query and return the DNS response bytes. Default-deny: a declared host is
    forwarded to the upstream resolver; anything else is answered NXDOMAIN. A name on the approved
    known-bad list is answered NXDOMAIN even if declared, and its record names the IOC and list
    version. Same rules for UDP and TCP."""
    qname, qtype = parse_question(data)
    lst = ioc_list if ioc_list is not None else _IOC
    hit = lst.match(qname) if lst is not None else None
    tag = ({"value": hit["value"], "list_version": lst.version,
            "class": hit.get("class", "attacker_infra")} if hit is not None else None)
    if hit is not None and hit.get("class", "attacker_infra") == "attacker_infra":
        _log(client_ip, qname, qtype, "block", transport, tag)
        return nxdomain_response(data)
    if host_matches(qname, declared):
        _log(client_ip, qname, qtype, "allow", transport, tag)
        try:
            return _forward(data, upstream)
        except OSError:
            return nxdomain_response(data)       # upstream failed -> deny
    _log(client_ip, qname, qtype, "block", transport, tag)
    return nxdomain_response(data)


def _serve_udp(sock, declared, upstream):
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        try:
            sock.sendto(process(data, addr[0], declared, upstream, "udp"), addr)
        except Exception as exc:                 # a bad packet must not stop logging
            sys.stderr.write(f"dns_logger udp: {type(exc).__name__}\n")


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def _serve_tcp_conn(conn, addr, declared, upstream):
    with conn:
        conn.settimeout(5)
        try:
            hdr = _recv_exact(conn, 2)                        # TCP DNS: 2-byte length prefix
            if not hdr:
                return
            data = _recv_exact(conn, int.from_bytes(hdr, "big"))
            if not data:
                return
            resp = process(data, addr[0], declared, upstream, "tcp")
            conn.sendall(len(resp).to_bytes(2, "big") + resp)
        except Exception as exc:
            sys.stderr.write(f"dns_logger tcp: {type(exc).__name__}\n")


def _serve_tcp(sock, declared, upstream):
    while True:
        try:
            conn, addr = sock.accept()
        except OSError:
            continue
        threading.Thread(target=_serve_tcp_conn, args=(conn, addr, declared, upstream),
                         daemon=True).start()


def serve(host="0.0.0.0", port=53, declared=None, upstream=None):
    global _IOC
    _IOC = load_from_env()
    declared = _declared() if declared is None else declared
    upstream = upstream or _upstream()

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((host, port))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((host, port))
    tcp.listen(16)

    threading.Thread(target=_serve_tcp, args=(tcp, declared, upstream), daemon=True).start()
    _serve_udp(udp, declared, upstream)


if __name__ == "__main__":
    serve()
