"""
API панели в стиле 3x-ui: узлы, инбаунды, пользователи, подписки.
"""
from __future__ import annotations

import os
import sys
import uuid as uuid_lib
from pathlib import Path

# Корень репозитория для импорта src
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from panel.backend import database as db

PANEL_SECRET = os.getenv("LDT_PANEL_SECRET", os.getenv("PLVPN_PANEL_SECRET", ""))


def require_panel_auth(request: Request) -> None:
    """Если задан LDT_PANEL_SECRET, требует заголовок X-API-Key или Authorization: Bearer <secret>."""
    if not PANEL_SECRET:
        return
    key = request.headers.get("X-API-Key") or (request.headers.get("Authorization") or "").replace("Bearer ", "").strip()
    if key != PANEL_SECRET:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


app = FastAPI(title="LDT Panel (Lockdown Transport)", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# --- Pydantic models ---
class NodeCreate(BaseModel):
    name: str
    address: str
    remark: str = ""


class InboundCreate(BaseModel):
    node_id: int
    port: int
    transport: str = "tcp"
    sni: str | None = None
    path: str | None = None
    remark: str = ""


class UserCreate(BaseModel):
    name: str = ""
    traffic_limit_gb: float = 0
    expire_days: int = 0


# --- Nodes ---
@app.get("/api/nodes", dependencies=[Depends(require_panel_auth)])
def api_list_nodes():
    return db.list_nodes()


@app.post("/api/nodes", dependencies=[Depends(require_panel_auth)])
def api_add_node(body: NodeCreate):
    return db.add_node(body.name, body.address, body.remark)


@app.delete("/api/nodes/{node_id}", dependencies=[Depends(require_panel_auth)])
def api_delete_node(node_id: int):
    db.delete_node(node_id)
    return {"ok": True}


# --- Inbounds ---
@app.get("/api/inbounds", dependencies=[Depends(require_panel_auth)])
def api_list_inbounds(node_id: int | None = None):
    return db.list_inbounds(node_id)


@app.post("/api/inbounds", dependencies=[Depends(require_panel_auth)])
def api_add_inbound(body: InboundCreate):
    return db.add_inbound(
        body.node_id, body.port, body.transport,
        body.sni, body.path, body.remark,
    )


@app.delete("/api/inbounds/{inbound_id}", dependencies=[Depends(require_panel_auth)])
def api_delete_inbound(inbound_id: int):
    db.delete_inbound(inbound_id)
    return {"ok": True}


# --- Users ---
@app.get("/api/users", dependencies=[Depends(require_panel_auth)])
def api_list_users():
    return db.list_users()


@app.post("/api/users", dependencies=[Depends(require_panel_auth)])
def api_add_user(body: UserCreate):
    user_uuid = str(uuid_lib.uuid4())
    traffic_bytes = int(body.traffic_limit_gb * (1024 ** 3)) if body.traffic_limit_gb else 0
    return db.add_user(user_uuid, body.name, traffic_bytes, body.expire_days)


@app.delete("/api/users/{user_id}", dependencies=[Depends(require_panel_auth)])
def api_delete_user(user_id: int):
    db.delete_user(user_id)
    return {"ok": True}


# --- Subscription link for a user ---
@app.get("/api/subscription/{user_uuid}", dependencies=[Depends(require_panel_auth)])
def api_subscription(user_uuid: str, base_url: str = ""):
    user = db.get_user_by_uuid(user_uuid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    nodes = db.list_nodes()
    inbounds = db.list_inbounds()
    links = []
    for ib in inbounds:
        node = next((n for n in nodes if n["id"] == ib["node_id"]), None)
        if not node:
            continue
        addr = node["address"]
        link = db.generate_subscription_url(
            base_url or "https://example.com",
            addr, ib["port"], ib["transport"],
            ib["sni"] or None, ib["path"] or None, user_uuid,
        )
        links.append(link)
    return {"user_uuid": user_uuid, "links": links, "subscription_text": "\n".join(links)}


# --- Whitelist domains for SNI dropdown ---
@app.get("/api/whitelist-domains", dependencies=[Depends(require_panel_auth)])
def api_whitelist_domains():
    p = REPO_ROOT / "panel" / "whitelist_domains.txt"
    if not p.exists():
        return []
    lines = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


# --- Serve frontend ---
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if (FRONTEND_DIR / "index.html").exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")


@app.on_event("startup")
def startup():
    db.init_db()


if __name__ == "__main__":
    import uvicorn
    host = os.getenv("LDT_PANEL_HOST", os.getenv("PLVPN_LISTEN_HOST", "0.0.0.0"))
    port = int(os.getenv("LDT_PANEL_PORT", os.getenv("PLVPN_PANEL_PORT", "2087")))
    uvicorn.run(app, host=host, port=port)
