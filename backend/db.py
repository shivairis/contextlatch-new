"""Database session factory and engine management for ContextLatch.

Provides a SQLAlchemy 2.x engine with connection pooling for both SQLite
(local) and PostgreSQL (shared) deployments. The engine is created once
and reused across requests.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker, Session

from backend.models import Base


def _resolve_database_url() -> str:
    """Resolve the database URL from environment variables."""
    database_url = os.environ.get("CONTEXTLATCH_DATABASE_URL", "").strip()
    if database_url:
        return database_url
    database_path = os.environ.get("CONTEXTLATCH_DATABASE", "")
    if database_path:
        return f"sqlite:///{database_path}"
    instance = Path(os.environ.get("CONTEXTLATCH_INSTANCE", Path.cwd() / "instance"))
    instance.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{instance / 'contextlatch.sqlite3'}"


def create_engine_from_url(database_url: str):
    """Create a SQLAlchemy engine from a database URL."""
    if database_url.startswith("postgresql://") or database_url.startswith("postgres://"):
        engine = create_engine(
            database_url,
            pool_size=10,
            max_overflow=20,
            pool_pre_ping=True,
            pool_recycle=3600,
            echo=False,
        )
    else:
        # SQLite for local development
        engine = create_engine(
            database_url,
            connect_args={"timeout": 30, "check_same_thread": False},
            pool_pre_ping=True,
            echo=False,
        )
        # Enable WAL mode for SQLite
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    return engine


def init_db(database_url: Optional[str] = None) -> "Engine":
    """Initialize the database: create engine and tables.

    For production, use Alembic migrations instead of create_all.
    """
    url = database_url or _resolve_database_url()
    engine = create_engine_from_url(url)
    Base.metadata.create_all(engine)
    # `create_all` creates fresh tables but does not evolve an existing SQLite
    # or PostgreSQL schema. Keep the identity schema additive for installations
    # upgraded from the earlier membership/session model.
    columns = {column["name"] for column in inspect(engine).get_columns("cl_users")}
    if "session_revoked_at" not in columns:
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE cl_users ADD COLUMN session_revoked_at NUMERIC(16, 6)"))
    return engine


def get_session_factory(engine) -> sessionmaker:
    """Get a session factory bound to the given engine."""
    return sessionmaker(bind=engine, expire_on_commit=False, class_=Session)


def get_session(session_factory: sessionmaker) -> Session:
    """Get a new database session."""
    return session_factory()
