"""Конфигурация панели."""
import os

LISTEN_HOST = os.getenv("PLVPN_LISTEN_HOST", "0.0.0.0")
PANEL_PORT = int(os.getenv("PLVPN_PANEL_PORT", "2087"))
PANEL_SECRET = os.getenv("PLVPN_PANEL_SECRET", "change-me-in-production")
DATABASE_PATH = os.getenv("PLVPN_DATABASE_PATH", "./panel.db")
