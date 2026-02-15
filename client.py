"""
LDT (Lockdown Transport) — простой TCP клиент для теста: handshake и эхо.
"""
from __future__ import annotations

import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.tunnel_ldt import FRAME_DATA, LDTTunnel, handshake_client


def main() -> None:
    host = "127.0.0.1"
    port = 8443
    if len(sys.argv) > 1:
        host = sys.argv[1]
    if len(sys.argv) > 2:
        port = int(sys.argv[2])

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))

    cipher, seq = handshake_client(sock)
    tunnel = LDTTunnel(sock, cipher, send_seq=seq)
    print("[client] Tunnel established")

    msg = b"Hello, LDT!"
    tunnel.send(msg)
    frame_type, echo = tunnel.recv()
    print(f"[client] Sent {len(msg)} bytes, received echo: {echo!r}")
    assert frame_type == FRAME_DATA and echo == msg, "Echo mismatch"

    tunnel.close()
    print("[client] Done")


if __name__ == "__main__":
    main()
