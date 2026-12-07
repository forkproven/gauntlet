"""Route chain traffic through the local HTTP proxy (build-VM plumbing).

The build VM's direct TLS egress is intercepted (handshakes to the chain
endpoint time out) and /etc/hosts is read-only. This module, when
explicitly enabled, does two process-local things:

1. starts the CONNECT relay from ``scripts/testnet_relay.py`` in a thread
   (listens on 127.0.0.1:443, tunnels to the real endpoint via the local
   proxy at 127.0.0.1:18080), and
2. patches ``socket.getaddrinfo`` **in this process only** so the testnet
   endpoint hostname resolves to 127.0.0.1.

TLS is still end-to-end: SNI and certificate validation use the real
hostname; only the TCP destination is the local relay. Nothing about the
chain, the account, or any transaction is faked — this is routing.

Enable with ``GAUNTLET_VIA_PROXY=1`` (neurons do this automatically when
the variable is set) or by calling :func:`apply_proxy_route` before
constructing a Subtensor.
"""

from __future__ import annotations

import os
import socket
import sys

TARGET_HOST = "test.finney.opentensor.ai"
_applied = False


def apply_proxy_route() -> bool:
    global _applied
    if _applied:
        return True
    scripts_dir = os.path.join(os.path.dirname(__file__), "..", "scripts")
    sys.path.insert(0, os.path.normpath(scripts_dir))
    try:
        import testnet_relay
    except Exception:
        return False
    testnet_relay.start_relay_thread()

    original = socket.getaddrinfo

    def patched(host, port, family=0, type=0, proto=0, flags=0):
        if host == TARGET_HOST:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("127.0.0.1", port))]
        return original(host, port, family, type, proto, flags)

    socket.getaddrinfo = patched
    _applied = True
    return True


def maybe_apply_from_env() -> bool:
    if os.environ.get("GAUNTLET_VIA_PROXY") == "1":
        return apply_proxy_route()
    return False
