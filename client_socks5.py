"""
Локальный SOCKS5-прокси: трафик идёт через LDT (Lockdown Transport).
Использование: python client_socks5.py "ldt://uuid@host:port?transport=tls&sni=..." [--listen 1080]
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.proxy_ldt import format_connect, is_error_response, OK_PAYLOAD
from src.tunnel_ldt import FRAME_DATA, FRAME_PONG, LDTTunnel, handshake_client
from src.transport_ldt import WsStream, tls_wrap_client, ws_handshake_client

from client_ldt import parse_ldt_url


def open_ldt_tunnel(
    host: str, port: int, transport: str, sni: str | None, path: str, uuid_str: str,
    max_retries: int = 3,
) -> tuple[LDTTunnel, object, socket.socket]:
    """Устанавливает LDT-соединение. При ошибке повторяет до max_retries с экспоненциальной задержкой."""
    import time
    last_err = None
    for attempt in range(max_retries):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(15)
            sock.connect((host, port))
            stream = sock
            if transport in ("tls", "wss"):
                stream = tls_wrap_client(sock, sni=sni, check_hostname=False)
            if transport in ("ws", "wss"):
                ws_handshake_client(stream, host, path)
                stream = WsStream(stream, is_client=True)
            cipher, seq = handshake_client(stream)
            tunnel = LDTTunnel(stream, cipher, send_seq=seq)
            if uuid_str:
                tunnel.send_auth(uuid_str.encode("utf-8"))
            return tunnel, stream, sock
        except (ConnectionError, OSError, ValueError) as e:
            last_err = e
            try:
                sock.close()
            except OSError:
                pass
            if attempt < max_retries - 1:
                time.sleep(2 ** attempt)
    raise last_err


def socks5_handshake(client: socket.socket) -> bool:
    """SOCKS5 без авторизации: читаем методы, отвечаем 0x00."""
    buf = client.recv(256)
    if len(buf) < 3 or buf[0] != 0x05:
        return False
    nmethods = buf[1]
    if len(buf) < 2 + nmethods:
        return False
    client.sendall(b"\x05\x00")  # no auth
    return True


def socks5_connect_request(client: socket.socket) -> tuple[str, int] | None:
    """Читаем CONNECT запрос, возвращаем (host, port) или None."""
    buf = b""
    while len(buf) < 5:
        chunk = client.recv(1024)
        if not chunk:
            return None
        buf += chunk
    if buf[0] != 0x05 or buf[1] != 0x01:  # CONNECT
        return None
    atype = buf[3]
    if atype == 0x01:  # IPv4
        if len(buf) < 10:
            return None
        host = ".".join(str(b) for b in buf[4:8])
        port = int.from_bytes(buf[8:10], "big")
        return (host, port)
    if atype == 0x03:  # domain
        dlen = buf[4]
        if len(buf) < 5 + dlen + 2:
            return None
        host = buf[5 : 5 + dlen].decode("utf-8", errors="replace")
        port = int.from_bytes(buf[5 + dlen : 7 + dlen], "big")
        return (host, port)
    return None


def socks5_reply(client: socket.socket, success: bool) -> None:
    """Отправляем ответ клиенту: успех или ошибка."""
    if success:
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    else:
        client.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")  # general failure


def handle_socks5_client(
    client_sock: socket.socket,
    ldt_url: str,
    opts: dict,
) -> None:
    """Один SOCKS5-клиент: handshake, CONNECT, открываем LDT, мост."""
    try:
        if not socks5_handshake(client_sock):
            return
        conn = socks5_connect_request(client_sock)
        if not conn:
            socks5_reply(client_sock, False)
            return
        host, port = conn

        try:
            tunnel, stream, sock = open_ldt_tunnel(
                opts["host"], opts["port"], opts["transport"],
                opts.get("sni"), opts.get("path", "/"), opts.get("uuid", ""),
            )
        except (ConnectionError, OSError, ValueError):
            socks5_reply(client_sock, False)
            return
        tunnel.send(format_connect(host, port))

        # Первый ответ: ERROR или OK (успех), затем данные
        first_ft, first_payload = tunnel.recv()
        if first_ft == FRAME_DATA and is_error_response(first_payload):
            socks5_reply(client_sock, False)
            tunnel.close()
            return
        socks5_reply(client_sock, True)
        # OK_PAYLOAD не пересылаем в SOCKS5-клиент; остальное — первый кусок данных
        if first_ft == FRAME_DATA and first_payload and first_payload != OK_PAYLOAD:
            client_sock.sendall(first_payload)

        stop = threading.Event()

        def ldt_to_client():
            try:
                while not stop.is_set():
                    ft, data = tunnel.recv()
                    if ft == FRAME_DATA and data:
                        client_sock.sendall(data)
                    if ft == FRAME_PONG:
                        continue
            except (ConnectionError, OSError):
                pass
            stop.set()

        def client_to_ldt():
            try:
                while not stop.is_set():
                    data = client_sock.recv(65536)
                    if not data:
                        break
                    tunnel.send(data)
            except (ConnectionError, OSError):
                pass
            stop.set()

        t1 = threading.Thread(target=ldt_to_client, daemon=True)
        t2 = threading.Thread(target=client_to_ldt, daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        try:
            tunnel.close()
            sock.close()
        except OSError:
            pass
    except Exception:
        try:
            socks5_reply(client_sock, False)
        except OSError:
            pass
    finally:
        try:
            client_sock.close()
        except OSError:
            pass


def main() -> None:
    p = argparse.ArgumentParser(description="LDT SOCKS5 proxy client")
    p.add_argument("url", help="ldt://uuid@host:port?transport=...")
    p.add_argument("--listen", default="127.0.0.1", help="SOCKS5 listen address")
    p.add_argument("--port", type=int, default=1080, help="SOCKS5 listen port")
    args = p.parse_args()

    opts = parse_ldt_url(args.url)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.listen, args.port))
    listener.listen(64)
    print(f"[ldt-socks5] SOCKS5 on {args.listen}:{args.port} -> LDT {opts['host']}:{opts['port']}")

    while True:
        client, _ = listener.accept()
        t = threading.Thread(
            target=handle_socks5_client,
            args=(client, args.url, opts),
            daemon=True,
        )
        t.start()


if __name__ == "__main__":
    main()
