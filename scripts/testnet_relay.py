#!/usr/bin/env python3
"""Local relay that lets the Bittensor SDK reach testnet from a VM whose
only egress is an HTTP proxy.

Why this exists: async-substrate-interface opens a raw TCP socket to the
chain endpoint itself (no HTTP-proxy support), while this VM's direct TLS
egress is intercepted and handshakes time out. The relay listens on
127.0.0.1:443; with one /etc/hosts line pointing the endpoint hostname at
127.0.0.1, the SDK's TLS handshake is tunnelled end-to-end through the
local proxy (CONNECT) to the real endpoint — certificates and SNI are
still validated against the real hostname; nothing is intercepted or
faked, this is routing only.

Usage (on the build VM; /etc/hosts is read-only there, so the shipped
route is the in-process one in ``gauntlet/netfix.py``, which patches
getaddrinfo for this process only and starts this relay in a thread):

    GAUNTLET_VIA_PROXY=1 .venv/bin/python neurons/validator.py --network test ...
    # or, with a writable /etc/hosts:
    echo "127.0.0.1 test.finney.opentensor.ai" >> /etc/hosts
    python3 scripts/testnet_relay.py &
"""

from __future__ import annotations

import os
import select
import socket
import sys
import threading

TARGET_HOST = "test.finney.opentensor.ai"
TARGET_PORT = 443
LISTEN = ("127.0.0.1", 443)


def _proxy_addr() -> tuple[str, int]:
    url = os.environ.get("GAUNTLET_PROXY", "http://127.0.0.1:18080")
    rest = url.split("://", 1)[-1].split("@")[-1]
    host, _, port = rest.partition(":")
    return host, int(port or 80)


def _open_tunnel() -> socket.socket:
    ph, pp = _proxy_addr()
    s = socket.create_connection((ph, pp), timeout=30)
    req = (f"CONNECT {TARGET_HOST}:{TARGET_PORT} HTTP/1.1\r\n"
           f"Host: {TARGET_HOST}:{TARGET_PORT}\r\n"
           "Proxy-Connection: Keep-Alive\r\n\r\n")
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError("proxy closed during CONNECT")
        buf += chunk
    if b" 200 " not in buf.split(b"\r\n", 1)[0]:
        raise ConnectionError(f"CONNECT refused: {buf[:100]!r}")
    return s


def _pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 60)
            if not r:
                break
            for src in r:
                data = src.recv(65536)
                if not data:
                    return
                (b if src is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def serve_forever() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(50)
    print(f"relay listening on {LISTEN} -> {TARGET_HOST}:{TARGET_PORT} "
          f"via proxy {_proxy_addr()}", flush=True)
    while True:
        client, _ = srv.accept()
        try:
            upstream = _open_tunnel()
        except Exception as e:  # noqa: BLE001
            print(f"tunnel failed: {e}", file=sys.stderr, flush=True)
            client.close()
            continue
        threading.Thread(target=_pipe, args=(client, upstream),
                         daemon=True).start()


def start_relay_thread() -> threading.Thread:
    t = threading.Thread(target=serve_forever, daemon=True)
    t.start()
    return t


def main() -> None:
    serve_forever()


if __name__ == "__main__":
    main()
