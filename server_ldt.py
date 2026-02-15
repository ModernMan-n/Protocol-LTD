"""
LDT (Lockdown Transport) сервер: TCP / TLS / WebSocket, handshake, учёт трафика по UUID.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.proxy_ldt import format_error, OK_PAYLOAD, parse_connect
from src.tunnel_ldt import FRAME_AUTH, FRAME_DATA, FRAME_PING, FRAME_PONG, LDTTunnel, handshake_server
from src.transport_ldt import WsStream, tls_wrap_server, ws_handshake_server

# Опционально: учёт трафика в БД панели
def _get_traffic_callback():
    db_path = os.getenv("LDT_DATABASE_PATH") or os.getenv("PLVPN_DATABASE_PATH")
    if not db_path:
        return None
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from panel.backend import database as db
        def on_traffic(uuid: str, up: int, down: int):
            try:
                db.add_traffic(uuid, up, down)
            except Exception:
                pass
        def is_allowed(uuid: str):
            try:
                return db.is_user_allowed(uuid)
            except Exception:
                return False
        return on_traffic, is_allowed
    except Exception:
        return None


def _bridge_ldt_to_remote(tunnel: LDTTunnel, remote: socket.socket, traffic_cb, user_uuid: str | None) -> None:
    """Читает из LDT, пишет в remote. Учитывает трафик вниз (down)."""
    try:
        while True:
            ft, payload = tunnel.recv(strict_replay=False)
            if ft == FRAME_PING:
                tunnel.send_pong()
                continue
            if ft == FRAME_PONG:
                continue
            if ft == FRAME_DATA and payload:
                if traffic_cb and user_uuid:
                    traffic_cb(user_uuid, 0, len(payload))
                remote.sendall(payload)
    except (ConnectionError, ValueError, OSError):
        pass
    finally:
        try:
            remote.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(
    client_sock: socket.socket,
    client_addr,
    transport: str,
    certfile: str | None,
    keyfile: str | None,
    ws_path: str,
    mode: str,
) -> None:
    stream = client_sock
    try:
        if transport == "tls" and certfile and keyfile:
            stream = tls_wrap_server(client_sock, certfile, keyfile)
        elif transport in ("ws", "wss"):
            stream = ws_handshake_server(client_sock, ws_path)
            stream = WsStream(stream, is_client=False)

        cipher, seq = handshake_server(stream)
        tunnel = LDTTunnel(stream, cipher, send_seq=seq)
        # Таймаут 120 с — закрытие зависших соединений
        base = getattr(stream, "_sock", stream)
        base.settimeout(120)
        print(f"[ldt] Tunnel established with {client_addr}")

        traffic_cb, is_allowed = _get_traffic_callback() or (None, lambda u: True)
        user_uuid: str | None = None
        up_total, down_total = 0, 0
        last_seen_seq: int = -1  # replay protection для DATA/AUTH

        while True:
            frame_type, payload = tunnel.recv(strict_replay=False)
            # Replay: отклоняем повторные или не по порядку DATA/AUTH
            if frame_type in (FRAME_DATA, FRAME_AUTH):
                if tunnel.last_recv_seq <= last_seen_seq:
                    break
                last_seen_seq = tunnel.last_recv_seq
            if frame_type == FRAME_PING:
                tunnel.send_pong()
                continue
            if frame_type == FRAME_PONG:
                continue
            if frame_type == FRAME_AUTH:
                try:
                    user_uuid = payload.decode("utf-8", errors="ignore").strip()
                    if not is_allowed(user_uuid):
                        break
                except Exception:
                    pass
                continue
            if frame_type == FRAME_DATA:
                if mode == "proxy":
                    conn = parse_connect(payload)
                    if conn:
                        host, port = conn
                        try:
                            remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            remote.settimeout(120)
                            remote.connect((host, port))
                        except OSError as err:
                            tunnel.send(format_error("connection_failed"))
                            break
                        tunnel.send(OK_PAYLOAD)  # сигнал «подключено», затем мост
                        # Мост: LDT <-> remote в двух потоках
                        def up_cb(u: int, d: int):
                            nonlocal up_total, down_total
                            up_total += u
                            down_total += d
                        def traffic_cb_proxy(uuid: str, up: int, down: int):
                            if traffic_cb:
                                traffic_cb(uuid, up, down)
                        t_down = threading.Thread(
                            target=_bridge_ldt_to_remote,
                            args=(tunnel, remote, traffic_cb_proxy if traffic_cb else None, user_uuid),
                            daemon=True,
                        )
                        t_down.start()
                        try:
                            while True:
                                data = remote.recv(65536)
                                if not data:
                                    break
                                up_total += len(data)
                                if traffic_cb and user_uuid:
                                    traffic_cb(user_uuid, len(data), 0)
                                tunnel.send(data)
                        except (ConnectionError, OSError):
                            pass
                        try:
                            remote.close()
                        except OSError:
                            pass
                        t_down.join(timeout=2)
                        break
                    # Не CONNECT — игнорируем в proxy mode
                    break
                # echo mode
                down_total += len(payload)
                tunnel.send(payload)
                up_total += len(payload)
    except (ConnectionError, ValueError, OSError) as e:
        print(f"[ldt] Client {client_addr} error: {e}")
    finally:
        if user_uuid and traffic_cb and (up_total or down_total):
            try:
                traffic_cb(user_uuid, up_total, down_total)
            except Exception:
                pass
        try:
            getattr(stream, "close", lambda: None)()
            client_sock.close()
        except OSError:
            pass


def main() -> None:
    p = argparse.ArgumentParser(description="LDT (Lockdown Transport) server")
    p.add_argument("--host", default="0.0.0.0", help="Listen host")
    p.add_argument("--port", type=int, default=8443, help="Listen port")
    p.add_argument("--transport", choices=("tcp", "tls", "ws", "wss"), default="tcp")
    p.add_argument("--cert", help="TLS cert file (for tls/wss)")
    p.add_argument("--key", help="TLS key file (for tls/wss)")
    p.add_argument("--ws-path", default="/", help="WebSocket path for ws/wss")
    p.add_argument("--mode", choices=("echo", "proxy"), default="echo", help="echo = эхо; proxy = прокси к целевому хосту")
    args = p.parse_args()

    if args.transport in ("tls", "wss") and (not args.cert or not args.key):
        print("For tls/wss provide --cert and --key")
        sys.exit(1)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(5)
    print(f"[ldt] Listening on {args.host}:{args.port} (transport={args.transport})")

    while True:
        client_sock, client_addr = server.accept()
        t = threading.Thread(
            target=handle_client,
            args=(client_sock, client_addr, args.transport, args.cert, args.key, args.ws_path, args.mode),
        )
        t.daemon = True
        t.start()


if __name__ == "__main__":
    main()
