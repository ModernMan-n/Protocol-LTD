"""
LDT (Lockdown Transport): обёртки транспорта — TLS (с SNI для whitelist) и WebSocket.
"""
from __future__ import annotations

import io
import socket
import ssl
import struct
from typing import Callable

# TLS: stdlib ssl
# WebSocket: минимальный фрейминг без внешних зависимостей


def tls_wrap_client(sock: socket.socket, sni: str | None = None, check_hostname: bool = False) -> ssl.SSLSocket:
    """
    Оборачивает сокет в TLS. sni — подмена SNI (для whitelist в РФ).
    check_hostname=False чтобы подключаться по IP с SNI к разрешённому домену.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = check_hostname
    ctx.verify_mode = ssl.CERT_NONE if not check_hostname else ssl.CERT_REQUIRED
    return ctx.wrap_socket(sock, server_hostname=sni or None)


def tls_wrap_server(
    sock: socket.socket,
    certfile: str,
    keyfile: str,
) -> ssl.SSLSocket:
    """Оборачивает сокет в TLS для сервера (cert + key)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    return ctx.wrap_socket(sock, server_side=True)


class WsStream:
    """
    Обёртка над сокетом: отправка/приём как у сокета, но данные упакованы в WebSocket binary frames.
    Только бинарные фреймы; один WS frame = один «пакет» при sendall; recv читает один WS frame и возвращает payload.
    """
    OPCODE_BINARY = 0x2
    FIN = 0x80

    def __init__(self, sock: socket.socket, is_client: bool = True):
        self._sock = sock
        self._is_client = is_client
        self._recv_buffer = b""

    def recv(self, n: int) -> bytes:
        """Читает до n байт; внутри читает целый WS frame и возвращает payload по кускам."""
        while len(self._recv_buffer) < n:
            frame = self._read_one_frame()
            self._recv_buffer += frame
        out = self._recv_buffer[:n]
        self._recv_buffer = self._recv_buffer[n:]
        return out

    def _read_one_frame(self) -> bytes:
        header = self._raw_recv(2)
        if len(header) < 2:
            raise ConnectionError("Connection closed")
        first, second = header[0], header[1]
        opcode = first & 0x0F
        masked = (second & 0x80) != 0
        length = second & 0x7F
        if length == 126:
            ext = self._raw_recv(2)
            length = struct.unpack("!H", ext)[0]
        elif length == 127:
            ext = self._raw_recv(8)
            length = struct.unpack("!Q", ext)[0]
        if masked:
            mask_key = self._raw_recv(4)
        payload = self._raw_recv(length)
        if masked:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return payload

    def _raw_recv(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Connection closed")
            buf += chunk
        return buf

    def sendall(self, data: bytes) -> None:
        """Отправляет data одним WebSocket binary frame."""
        length = len(data)
        if length < 126:
            header = struct.pack("!BB", self.FIN | self.OPCODE_BINARY, length)
        elif length < 65536:
            header = struct.pack("!BBH", self.FIN | self.OPCODE_BINARY, 126, length)
        else:
            header = struct.pack("!BBQ", self.FIN | self.OPCODE_BINARY, 127, length)
        if self._is_client:
            import os
            mask_key = os.urandom(4)
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            self._sock.sendall(header + mask_key + payload)
        else:
            self._sock.sendall(header + data)

    def close(self) -> None:
        self._sock.close()


def ws_handshake_server(sock: socket.socket, path_prefix: str = "/") -> socket.socket:
    """
    Читает HTTP Upgrade request, отвечает 101, возвращает тот же сокет для последующей обёртки в WsStream.
    path_prefix: ожидаемый path (например "/" или "/api/ws"). Пока принимаем любой path.
    """
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Connection closed")
        buf += chunk
    lines = buf.decode("utf-8", errors="ignore").split("\r\n")
    req_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    key = headers.get("sec-websocket-key", "")
    import base64
    import hashlib
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "\r\n"
    )
    sock.sendall(response.encode())
    return sock


def ws_handshake_client(sock: socket.socket, host: str, path: str = "/") -> None:
    """Отправляет HTTP Upgrade request для WebSocket."""
    import base64
    import os
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Connection closed")
        buf += chunk
    if b"101" not in buf.split(b"\r\n")[0]:
        raise ConnectionError("WebSocket upgrade failed")
    return None
