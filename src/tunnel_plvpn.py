"""
PL-VPN: туннель — handshake и обёртка над сокетом для шифрованного обмена.
"""
from __future__ import annotations

import socket
from typing import Callable

from .crypto_plvpn import (
    ChaCha20Poly1305,
    KEY_SIZE,
    derive_session_key,
    derive_shared_secret,
    encode_version_frame,
    generate_keypair,
    make_cipher,
    parse_version_frame,
)
from .protocol_plvpn import read_exact, read_frame, send_frame


def handshake_client(sock: socket.socket) -> tuple[ChaCha20Poly1305, int]:
    """
    Выполняет handshake на стороне клиента.
    Возвращает (cipher, next_seq_for_send).
    """

    def recv(n: int) -> bytes:
        return sock.recv(n)

    def send(data: bytes) -> None:
        sock.sendall(data)

    # 1. Отправить версию
    send(encode_version_frame())
    # 2. Получить версию сервера
    ver_data = read_exact(recv, 5)
    parse_version_frame(ver_data)
    # 3. Обмен ключами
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

    # 1. Получить версию клиента
    ver_data = read_exact(recv, 5)
    parse_version_frame(ver_data)
    # 2. Ответить версией
    send(encode_version_frame())
    # 3. Обмен ключами
    peer_pub = read_exact(recv, KEY_SIZE)
    priv, pub = generate_keypair()
    send(pub)
    shared = derive_shared_secret(priv, peer_pub)
    key = derive_session_key(shared, pub, peer_pub)
    cipher = make_cipher(key)
    return cipher, 0


class PLVPNTunnel:
    """Обёртка: сокет + cipher + счётчик seq для отправки и приёма кадров."""

    def __init__(
        self,
        sock: socket.socket,
        cipher: ChaCha20Poly1305,
        send_seq: int = 0,
        is_server: bool = False,
    ):
        self._sock = sock
        self._cipher = cipher
        self._send_seq = send_seq
        self._recv_seq_expected = 0  # опционально проверять порядок

    def send(self, payload: bytes) -> None:
        send_frame(self._sock.sendall, self._cipher, self._send_seq, payload)
        self._send_seq = (self._send_seq + 1) & 0xFFFFFFFF

    def recv(self) -> bytes:
        seq, payload = read_frame(self._sock.recv, self._cipher)
        # Можно проверять seq == self._recv_seq_expected для anti-replay
        self._recv_seq_expected = (seq + 1) & 0xFFFFFFFF
        return payload

    def close(self) -> None:
        self._sock.close()
