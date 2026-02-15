"""
LDT (Lockdown Transport): туннель — handshake и обёртка над сокетом для шифрованного обмена.
"""
from __future__ import annotations

import socket
from typing import Callable

from .crypto_ldt import (
    ChaCha20Poly1305,
    KEY_SIZE,
    derive_session_key,
    derive_shared_secret,
    encode_version_frame,
    generate_keypair,
    make_cipher,
    parse_version_frame,
)
from .protocol_ldt import FRAME_AUTH, FRAME_DATA, FRAME_PING, FRAME_PONG, read_exact, read_frame, send_frame


def handshake_client(sock: socket.socket) -> tuple[ChaCha20Poly1305, int]:
    """
    Выполняет handshake на стороне клиента.
    Возвращает (cipher, next_seq_for_send).
    """
    def recv(n: int) -> bytes:
        return sock.recv(n)

    def send(data: bytes) -> None:
        sock.sendall(data)

    send(encode_version_frame())
    ver_data = read_exact(recv, 5)
    parse_version_frame(ver_data)
    priv, pub = generate_keypair()
    send(pub)
    peer_pub = read_exact(recv, KEY_SIZE)
    shared = derive_shared_secret(priv, peer_pub)
    key = derive_session_key(shared, pub, peer_pub)
    cipher = make_cipher(key)
    return cipher, 0


def handshake_server(sock: socket.socket) -> tuple[ChaCha20Poly1305, int]:
    """
    Выполняет handshake на стороне сервера.
    Возвращает (cipher, next_seq_for_send).
    """
    def recv(n: int) -> bytes:
        return sock.recv(n)

    def send(data: bytes) -> None:
        sock.sendall(data)

    ver_data = read_exact(recv, 5)
    parse_version_frame(ver_data)
    send(encode_version_frame())
    peer_pub = read_exact(recv, KEY_SIZE)
    priv, pub = generate_keypair()
    send(pub)
    shared = derive_shared_secret(priv, peer_pub)
    key = derive_session_key(shared, pub, peer_pub)
    cipher = make_cipher(key)
    return cipher, 0


class LDTTunnel:
    """Обёртка: сокет + cipher + счётчик seq для отправки и приёма кадров."""

    def __init__(
        self,
        sock: socket.socket,
        cipher: ChaCha20Poly1305,
        send_seq: int = 0,
    ):
        self._sock = sock
        self._cipher = cipher
        self._send_seq = send_seq
        self._recv_seq_expected = 0
        self._last_recv_seq: int = -1  # для проверки replay на сервере

    def send(self, payload: bytes, frame_type: int = FRAME_DATA) -> None:
        """Отправляет кадр. frame_type: FRAME_DATA, FRAME_AUTH, FRAME_PING, FRAME_PONG."""
        send_frame(self._sock.sendall, self._cipher, self._send_seq, payload, frame_type)
        self._send_seq = (self._send_seq + 1) & 0xFFFFFFFF

    def recv(self, strict_replay: bool = False) -> tuple[int, bytes]:
        """Возвращает (frame_type, payload). При strict_replay бросает ValueError при повторе seq."""
        frame_type, seq, payload = read_frame(self._sock.recv, self._cipher)
        if strict_replay and frame_type in (FRAME_DATA, FRAME_AUTH):
            if seq <= self._recv_seq_expected - 1 and self._recv_seq_expected > 0:
                raise ValueError("Replay or out-of-order frame")
        self._last_recv_seq = seq
        self._recv_seq_expected = (seq + 1) & 0xFFFFFFFF
        return frame_type, payload

    @property
    def last_recv_seq(self) -> int:
        """Seq последнего принятого кадра (для проверки replay на сервере)."""
        return self._last_recv_seq

    def send_auth(self, uuid_bytes: bytes) -> None:
        """Отправляет кадр аутентификации (UUID для учёта трафика)."""
        self.send(uuid_bytes, frame_type=FRAME_AUTH)

    def send_ping(self) -> None:
        """Отправляет PING (keepalive). Ожидается PONG от другой стороны."""
        self.send(b"", frame_type=FRAME_PING)

    def send_pong(self) -> None:
        """Ответ на PING."""
        self.send(b"", frame_type=FRAME_PONG)

    def close(self) -> None:
        self._sock.close()
