"""Shared database helpers for ContextLatch backend."""

import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import psycopg
    from psycopg.rows import dict_row
except Exception:
    psycopg = None

ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", ROOT / "instance"))
DB_PATH = Path(os.environ.get("CONTEXTLATCH_DATABASE", INSTANCE / "contextlatch.sqlite3"))
DATABASE_URL = os.environ.get("CONTEXTLATCH_DATABASE_URL", "").strip()


def connect_sqlite(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def connect_postgres(url: str):
    if psycopg is None:
        raise RuntimeError("psycopg not installed")
    conn = psycopg.connect(url, row_factory=dict_row)
    return conn


def _connect():
    if DATABASE_URL:
        return connect_postgres(DATABASE_URL)
    return connect_sqlite(DB_PATH)