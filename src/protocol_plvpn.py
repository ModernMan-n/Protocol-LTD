"""
PL-VPN: формат кадров и чтение/запись по сокету.
"""
from __future__ import annotations

import struct
from typing import Callable

from .crypto_plvpn import ChaCha20Poly1305, decrypt, encrypt, make_cipher

# Типы кадров
FRAME_DATA = 0x01

# Формат заголовка: type (1) + seq (4) + length (2) = 7 байт
HEADER_SIZE = 7
HEADER_FMT = "!BIH"  # big-endian: uint8, uint32, uint16


def build_frame(cipher: ChaCha20Poly1305, seq: int, payload: bytes) -> bytes:
    """Собирает кадр: заголовок (type, seq, len) + зашифрованный payload."""
    encrypted = encrypt(cipher, payload)
    length = len(encrypted)
    header = struct.pack(HEADER_FMT, FRAME_DATA, seq & 0xFFFFFFFF, length)
    return header + encrypted


def parse_header(data: bytes) -> tuple[int, int, int]:
    """Парсит заголовок; возвращает (type, seq, length)."""
    if len(data) < HEADER_SIZE:
        raise ValueError("Header too short")
    t, seq, length = struct.unpack(HEADER_FMT, data[:HEADER_SIZE])
    return t, seq, length


def read_exact(sock_recv: Callable[[int], bytes], n: int) -> bytes:
    """Читает ровно n байт из сокета (через recv)."""
    buf = b""
    while len(buf) < n:
        chunk = sock_recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed")
        buf += chunk
    return buf


def read_frame(sock_recv: Callable[[int], bytes], cipher: ChaCha20Poly1305) -> tuple[int, bytes]:
    """
    Читает один кадр: заголовок + зашифрованный payload.
    Возвращает (seq, plaintext_payload).
    """
    header = read_exact(sock_recv, HEADER_SIZE)
    frame_type, seq, length = parse_header(header)
    if frame_type != FRAME_DATA:
        raise ValueError(f"Unknown frame type: {frame_type}")
    encrypted = read_exact(sock_recv, length)
    plain = decrypt(cipher, encrypted)
    return seq, plain


def send_frame(
    sock_send: Callable[[bytes], None],
    cipher: ChaCha20Poly1305,
    seq: int,
    payload: bytes,
) -> None:
    """Отправляет один кадр с данными."""
    frame = build_frame(cipher, seq, payload)
    sock_send(frame)
