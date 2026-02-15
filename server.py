"""
LDT (Lockdown Transport) — простой TCP сервер для теста: handshake и эхо.
"""
from __future__ import annotations

import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.tunnel_ldt import FRAME_DATA, LDTTunnel, handshake_server


def handle_client(client_sock: socket.socket, client_addr) -> None:
    """Обрабатывает одного клиента: handshake и эхо."""
    try:
        cipher, seq = handshake_server(client_sock)
        tunnel = LDTTunnel(client_sock, cipher, send_seq=seq)
        print(f"[server] Tunnel established with {client_addr}")

        while True:
            frame_type, payload = tunnel.recv()
            if frame_type != FRAME_DATA:
                continue
            print(f"[server] Received {len(payload)} bytes")
            tunnel.send(payload)
    except (ConnectionError, ValueError, OSError) as e:
        print(f"[server] Client {client_addr} error: {e}")
    finally:
        try:
            client_sock.close()
        except OSError:
            pass


def main() -> None:
    host = "0.0.0.0"
    port = 8443
    if len(sys.argv) > 1:
        port = int(sys.argv[1])

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(5)
    print(f"[server] Listening on {host}:{port}")

    while True:
        client_sock, client_addr = server.accept()
        t = threading.Thread(target=handle_client, args=(client_sock, client_addr))
        t.daemon = True
        t.start()


if __name__ == "__main__":
    main()
