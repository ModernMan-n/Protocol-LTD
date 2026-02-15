"""
PL-VPN: криптография — обмен ключами X25519 и шифрование ChaCha20-Poly1305.
"""
from __future__ import annotations

import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


PROTOCOL_SIGNATURE = b"PLVN"
PROTOCOL_VERSION = 1
HKDF_SALT = b"PL-VPN-v1"
HKDF_INFO_PREFIX = b"PL-VPN session key"
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


def generate_keypair() -> Tuple[X25519PrivateKey, bytes]:
    """Генерирует пару ключей X25519; возвращает (private_key, public_bytes)."""
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def derive_shared_secret(
    private_key: X25519PrivateKey,
    peer_public_bytes: bytes,
) -> bytes:
    """Вычисляет общий секрет по своему приватному и чужому публичному ключу."""
    peer_public = X25519PublicKey.from_public_bytes(peer_public_bytes)
    shared = private_key.exchange(peer_public)
    return shared


def derive_session_key(
    shared_secret: bytes,
    our_public: bytes,
    peer_public: bytes,
) -> bytes:
    """Выводит 32-байтный ключ сессии через HKDF. Порядок ключей в info канонический (лексикографический), чтобы клиент и сервер получили один и тот же ключ."""
    first, second = (our_public, peer_public) if our_public < peer_public else (peer_public, our_public)
    info = HKDF_INFO_PREFIX + first + second
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=HKDF_SALT,
        info=info,
    ).derive(shared_secret)


def make_cipher(session_key: bytes) -> ChaCha20Poly1305:
    """Создаёт cipher для шифрования/расшифровки."""
    return ChaCha20Poly1305(session_key)


def encrypt(cipher: ChaCha20Poly1305, plaintext: bytes, nonce: bytes | None = None) -> bytes:
    """Шифрует plaintext; nonce 12 байт. Если nonce не передан — генерируется случайный."""
    if nonce is None:
        nonce = os.urandom(NONCE_SIZE)
    ct = cipher.encrypt(nonce, plaintext, None)
    return nonce + ct


def decrypt(cipher: ChaCha20Poly1305, payload: bytes) -> bytes:
    """Расшифровывает payload = nonce (12) + ciphertext+tag."""
    if len(payload) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Payload too short")
    nonce = payload[:NONCE_SIZE]
    return cipher.decrypt(nonce, payload[NONCE_SIZE:], None)


def encode_version_frame() -> bytes:
    """Байты для отправки версии протокола: PLVN + version."""
    return PROTOCOL_SIGNATURE + bytes([PROTOCOL_VERSION])


def parse_version_frame(data: bytes) -> int:
    """Парсит кадр версии; возвращает версию. Бросает при неверной сигнатуре."""
    if len(data) < 5 or data[:4] != PROTOCOL_SIGNATURE:
        raise ValueError("Invalid protocol signature")
    return data[4]
