"""Phase 2 sandbox (P2-4). Submitted code runs ONLY here, never on the host and never in
the scanner containers (CLAUDE.md Phase 2 rule 1).

B1 is the network boundary. Only the sandbox container (which would run submitted code)
runs under gVisor (--runtime=runsc); the proxy and DNS logger are our own trusted
infrastructure and run under normal runc on the same internal network, so they use
Docker's embedded resolver reliably instead of fighting it inside gVisor.

  internal network (--internal, no route out)        egress network (route out)
     sandbox[runsc] ─┬─► proxy[runc] (Squid, allow-list) ─► declared hosts only
                     └─► dns-logger[runc]  (logs every query; resolves only
                         declared hosts, NXDOMAIN otherwise)
"""
