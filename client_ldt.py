"""
LDT (Lockdown Transport) клиент: парсит ldt:// ссылку, подключается с выбранным транспортом (TLS+SNI / WS).
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.tunnel_ldt import FRAME_DATA, FRAME_PONG, LDTTunnel, handshake_client
from src.transport_ldt import WsStream, tls_wrap_client, ws_handshake_client


def parse_ldt_url(url: str) -> dict:
    """
    Парсит ldt://uuid@host:port?transport=tls&sni=cloud.mail.ru&path=/api/ws
    Возвращает dict: host, port, uuid, transport, sni, path.
    """
    if not url.startswith("ldt://"):
        url = "ldt://" + url.lstrip("/")
    parsed = urllib.parse.urlparse(url)
    netloc = parsed.netloc or parsed.path
    host, _, port_str = netloc.rpartition(":")
    port = int(port_str) if port_str else 8443
    if "@" in netloc:
        uuid_part, rest = netloc.split("@", 1)
        user_uuid = uuid_part.strip()
        host, _, port_str = rest.rpartition(":")
        port = int(port_str) if port_str else 8443
    else:
        user_uuid = ""
    qs = urllib.parse.parse_qs(parsed.query)
    transport = (qs.get("transport") or ["tcp"])[0]
    sni = (qs.get("sni") or [None])[0]
    path = (qs.get("path") or ["/"])[0]
    return {
        "host": host or "127.0.0.1",
        "port": port,
        "uuid": user_uuid,
        "transport": transport,
        "sni": sni,
        "path": path or "/",
    }


def main() -> None:
    p = argparse.ArgumentParser(description="LDT (Lockdown Transport) client")
    p.add_argument("url", nargs="?", help="ldt://uuid@host:port?transport=tls&sni=... or host port")
    p.add_argument("--host", help="Server host (if url not used)")
    p.add_argument("--port", type=int, default=8443, help="Server port")
    p.add_argument("--transport", choices=("tcp", "tls", "ws", "wss"), default="tcp")
    p.add_argument("--sni", help="SNI for TLS (whitelist domain)")
    p.add_argument("--path", default="/", help="WebSocket path")
    p.add_argument("--uuid", default="", help="User UUID for traffic accounting")
    p.add_argument("--test", action="store_true", help="Send test message and exit")
    p.add_argument("--keepalive", type=float, default=0, help="Send PING every N seconds (0=off)")
    args = p.parse_args()

    if args.url:
        opts = parse_ldt_url(args.url)
        host, port = opts["host"], opts["port"]
        uuid_str = opts["uuid"]
        transport = opts["transport"]
        sni = opts["sni"]
        path = opts["path"]
    else:
        host = args.host or "127.0.0.1"
        port = args.port
        uuid_str = args.uuid
        transport = args.transport
        sni = args.sni
        path = args.path

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))

    stream = sock
    if transport in ("tls", "wss"):
        stream = tls_wrap_client(sock, sni=sni, check_hostname=False)
    if transport in ("ws", "wss"):
        ws_handshake_client(stream, host, path)
        stream = WsStream(stream, is_client=True)

    cipher, seq = handshake_client(stream)
    tunnel = LDTTunnel(stream, cipher, send_seq=seq)
    print("[ldt] Tunnel established")

    if uuid_str:
        tunnel.send_auth(uuid_str.encode("utf-8"))

    if args.test:
        msg = b"Hello, LDT!"
        tunnel.send(msg)
        ft, echo = tunnel.recv()
        print(f"[ldt] Echo: {echo!r}")
        assert echo == msg
    else:
        import threading

        stop = threading.Event()

        def reader():
            try:
                while not stop.is_set():
                    ft, data = tunnel.recv()
                    if ft == FRAME_DATA and data:
                        sys.stdout.buffer.write(data)
                        sys.stdout.buffer.flush()
            except (ConnectionError, ValueError, OSError):
                pass
            stop.set()

        def writer():
            try:
                while not stop.is_set():
                    data = sys.stdin.buffer.read(4096)
                    if not data:
                        break
                    tunnel.send(data)
            except (ConnectionError, OSError):
                pass
            stop.set()

        def keepalive_thread():
            if args.keepalive <= 0:
                return
            import time
            while not stop.is_set():
                stop.wait(timeout=args.keepalive)
                if stop.is_set():
                    break
                try:
                    tunnel.send_ping()
                except (ConnectionError, OSError):
                    break

        tr = threading.Thread(target=reader, daemon=True)
        tw = threading.Thread(target=writer, daemon=True)
        tk = threading.Thread(target=keepalive_thread, daemon=True)
        tr.start()
        tw.start()
        tk.start()
        tr.join()
        tw.join()
        tk.join()
    tunnel.close()
    print("[ldt] Done")


if __name__ == "__main__":
    main()
