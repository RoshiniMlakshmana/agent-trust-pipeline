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
import time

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


def _log(client, qname, qtype, decision):
    rec = {"kind": "dns", "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.gmtime()),
           "client": client, "qname": qname, "qtype": qtype, "decision": decision}
    sys.stdout.write(json.dumps(rec) + "\n")
    sys.stdout.flush()


def _forward(data, upstream, timeout=5):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fwd:
        fwd.settimeout(timeout)
        fwd.sendto(data, upstream)
        reply, _ = fwd.recvfrom(4096)
    return reply


def serve(host="0.0.0.0", port=53, declared=None, upstream=None):
    declared = _declared() if declared is None else declared
    upstream = upstream or _upstream()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        try:
            qname, qtype = parse_question(data)
            if host_matches(qname, declared):
                _log(addr[0], qname, qtype, "allow")
                try:
                    sock.sendto(_forward(data, upstream), addr)
                except OSError:
                    sock.sendto(nxdomain_response(data), addr)   # upstream failed -> deny
            else:
                _log(addr[0], qname, qtype, "block")
                sock.sendto(nxdomain_response(data), addr)
        except Exception as exc:                 # a bad packet must not stop logging
            sys.stderr.write(f"dns_logger: {type(exc).__name__}\n")


if __name__ == "__main__":
    serve()
