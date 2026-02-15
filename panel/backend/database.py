"""SQLite хранилище для узлов, инбаундов и пользователей."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

_DEFAULT_DB = Path(__file__).resolve().parent.parent / "panel.db"


def _db_path() -> str:
    return os.getenv("PLVPN_DATABASE_PATH", str(_DEFAULT_DB))


def _get_conn() -> sqlite3.Connection:
    path = _db_path()
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            remark TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS inbounds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
            port INTEGER NOT NULL,
            transport TEXT NOT NULL DEFAULT 'tcp',
            sni TEXT,
            path TEXT,
            remark TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uuid TEXT UNIQUE NOT NULL,
            name TEXT,
            traffic_limit_bytes INTEGER DEFAULT 0,
            expire_ts INTEGER,
            enabled INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS user_traffic (
            user_id INTEGER NOT NULL REFERENCES users(id),
            up_bytes INTEGER DEFAULT 0,
            down_bytes INTEGER DEFAULT 0,
            PRIMARY KEY (user_id)
        );
        """)
        conn.commit()
    finally:
        conn.close()


def list_nodes() -> list[dict[str, Any]]:
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT id, name, address, remark, created_at FROM nodes ORDER BY id").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_node(name: str, address: str, remark: str = "") -> dict[str, Any]:
    conn = _get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO nodes (name, address, remark) VALUES (?, ?, ?)",
            (name, address, remark),
        )
        conn.commit()
        row = conn.execute("SELECT id, name, address, remark, created_at FROM nodes WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def delete_node(node_id: int) -> None:
    conn = _get_conn()
    try:
        conn.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
        conn.commit()
    finally:
        conn.close()


def list_inbounds(node_id: int | None = None) -> list[dict[str, Any]]:
    conn = _get_conn()
    try:
        if node_id is not None:
            rows = conn.execute(
                "SELECT id, node_id, port, transport, sni, path, remark, created_at FROM inbounds WHERE node_id = ? ORDER BY id",
                (node_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, node_id, port, transport, sni, path, remark, created_at FROM inbounds ORDER BY id"
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_inbound(
    node_id: int,
    port: int,
    transport: str = "tcp",
    sni: str | None = None,
    path: str | None = None,
    remark: str = "",
) -> dict[str, Any]:
    conn = _get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO inbounds (node_id, port, transport, sni, path, remark) VALUES (?, ?, ?, ?, ?, ?)",
            (node_id, port, transport, sni or "", path or "", remark),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, node_id, port, transport, sni, path, remark, created_at FROM inbounds WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return dict(row)
    finally:
        conn.close()


def delete_inbound(inbound_id: int) -> None:
    conn = _get_conn()
    try:
        conn.execute("DELETE FROM inbounds WHERE id = ?", (inbound_id,))
        conn.commit()
    finally:
        conn.close()


def list_users() -> list[dict[str, Any]]:
    conn = _get_conn()
    try:
        rows = conn.execute(
            """SELECT u.id, u.uuid, u.name, u.traffic_limit_bytes, u.expire_ts, u.enabled, u.created_at,
                      COALESCE(t.up_bytes,0) AS up_bytes, COALESCE(t.down_bytes,0) AS down_bytes
               FROM users u LEFT JOIN user_traffic t ON u.id = t.user_id ORDER BY u.id"""
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_user(
    uuid: str,
    name: str = "",
    traffic_limit_bytes: int = 0,
    expire_days: int = 0,
) -> dict[str, Any]:
    import time
    conn = _get_conn()
    try:
        expire_ts = int(time.time()) + expire_days * 86400 if expire_days else None
        cur = conn.execute(
            "INSERT INTO users (uuid, name, traffic_limit_bytes, expire_ts, enabled) VALUES (?, ?, ?, ?, 1)",
            (uuid, name or uuid[:8], traffic_limit_bytes, expire_ts),
        )
        conn.execute("INSERT INTO user_traffic (user_id, up_bytes, down_bytes) VALUES (?, 0, 0)", (cur.lastrowid,))
        conn.commit()
        row = conn.execute(
            "SELECT id, uuid, name, traffic_limit_bytes, expire_ts, enabled, created_at FROM users WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return dict(row)
    finally:
        conn.close()


def delete_user(user_id: int) -> None:
    conn = _get_conn()
    try:
        conn.execute("DELETE FROM user_traffic WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()


def get_user_by_uuid(uuid: str) -> dict[str, Any] | None:
    conn = _get_conn()
    try:
        row = conn.execute(
            """SELECT u.id, u.uuid, u.name, u.traffic_limit_bytes, u.expire_ts, u.enabled,
                      COALESCE(t.up_bytes,0) AS up_bytes, COALESCE(t.down_bytes,0) AS down_bytes
               FROM users u LEFT JOIN user_traffic t ON u.id = t.user_id WHERE u.uuid = ?""",
            (uuid,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def is_user_allowed(uuid: str) -> bool:
    """Проверяет: пользователь включён, не истёк срок, в пределах лимита трафика."""
    user = get_user_by_uuid(uuid)
    if not user or not user.get("enabled"):
        return False
    if user.get("expire_ts") and user["expire_ts"] < __import__("time").time():
        return False
    limit = user.get("traffic_limit_bytes") or 0
    if limit <= 0:
        return True
    up = user.get("up_bytes") or 0
    down = user.get("down_bytes") or 0
    return (up + down) < limit


def add_traffic(uuid: str, up_bytes: int, down_bytes: int) -> None:
    """Увеличивает счётчики трафика пользователя по UUID."""
    conn = _get_conn()
    try:
        row = conn.execute("SELECT id FROM users WHERE uuid = ?", (uuid,)).fetchone()
        if not row:
            return
        user_id = row["id"]
        conn.execute(
            """INSERT INTO user_traffic (user_id, up_bytes, down_bytes) VALUES (?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET
                 up_bytes = up_bytes + excluded.up_bytes,
                 down_bytes = down_bytes + excluded.down_bytes""",
            (user_id, up_bytes, down_bytes),
        )
        conn.commit()
    finally:
        conn.close()


def generate_subscription_url(base_url: str, node_address: str, port: int, transport: str, sni: str | None, path: str | None, user_uuid: str) -> str:
    """Формирует ссылку подписки в формате ldt:// (Lockdown Transport)."""
    # Формат: ldt://user_uuid@node:port?transport=tls&sni=cloud.mail.ru
    params = [f"transport={transport}"]
    if sni:
        params.append(f"sni={sni}")
    if path:
        params.append(f"path={path}")
    q = "&".join(params)
    return f"ldt://{user_uuid}@{node_address}:{port}?{q}"
