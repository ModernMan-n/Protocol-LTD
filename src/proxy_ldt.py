"""
LDT поверх протокола прокси: первый DATA-кадр = CONNECT host port, далее мост LDT <-> TCP.
"""
from __future__ import annotations

CONNECT_PREFIX = b"CONNECT "
ERROR_PREFIX = b"ERROR "
OK_PAYLOAD = b"OK\n"  # первый DATA от сервера после успешного connect


def format_connect(host: str, port: int) -> bytes:
    """Формирует payload для запроса подключения к host:port."""
    return CONNECT_PREFIX + host.encode("utf-8") + b" " + str(port).encode("utf-8") + b"\n"


def parse_connect(payload: bytes) -> tuple[str, int] | None:
    """Парсит CONNECT host port\\n. Возвращает (host, port) или None."""
    if not payload.startswith(CONNECT_PREFIX):
        return None
    rest = payload[len(CONNECT_PREFIX) :].strip()
    parts = rest.split(None, 1)
    if len(parts) < 2:
        return None
    host = parts[0].decode("utf-8", errors="replace")
    try:
        port = int(parts[1])
    except ValueError:
        return None
    return (host, port)


def format_error(message: str) -> bytes:
    """Ответ сервера при ошибке (например connection_failed)."""
    return ERROR_PREFIX + message.encode("utf-8") + b"\n"


def is_error_response(payload: bytes) -> bool:
    """Проверяет, является ли payload ответом об ошибке от сервера."""
    return payload.startswith(ERROR_PREFIX)
