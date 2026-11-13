"""Small SQLite/PostgreSQL DB-API bridge for the console persistence layer.

SQLite remains the zero-setup local demo store. PostgreSQL is the shared
transactional option for hosted/multi-replica deployments. This module only
normalizes the SQL used by this project; it is not a general SQL dialect.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Mapping


class HybridRow(Mapping):
    """Mapping row that also preserves sqlite3.Row-style integer indexing."""

    def __init__(self, names, values):
        self._names = tuple(names)
        self._values = tuple(values)
        self._mapping = dict(zip(self._names, self._values))

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return self._mapping[key]

    def __iter__(self):
        return iter(self._names)

    def __len__(self):
        return len(self._names)

    def keys(self):
        return self._names


def hybrid_row_factory(cursor):
    # Psycopg calls the configured row factory for every executed statement,
    # including schema/transaction statements that have no result set.
    if cursor.description is None:
        return lambda values: values
    names = [column.name for column in cursor.description]
    return lambda values: HybridRow(names, values)


def postgres_sql(sql):
    """Translate the handful of SQLite idioms used in backend/main.py."""
    statement = sql.strip()
    if statement.upper().startswith("PRAGMA JOURNAL_MODE=WAL"):
        return "SELECT 'wal' AS journal_mode"
    if statement.upper().startswith("PRAGMA QUICK_CHECK"):
        return "SELECT 'ok' AS quick_check"
    if statement.upper().startswith("PRAGMA TABLE_INFO("):
        match = re.fullmatch(r"PRAGMA\s+table_info\(([A-Za-z_][A-Za-z0-9_]*)\)", statement, re.I)
        if not match:
            raise ValueError("Unsupported table name in schema inspection")
        table = match.group(1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
            raise ValueError("Unsupported table name in schema inspection")
        return (
            "SELECT column_name AS name FROM information_schema.columns "
            "WHERE table_schema=current_schema() AND table_name='" + table + "'"
        )
    statement = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "BIGSERIAL PRIMARY KEY", statement, flags=re.I)
    statement = re.sub(r"\bBLOB\b", "BYTEA", statement, flags=re.I)
    statement = re.sub(r"LIMIT\s+-1\s+OFFSET", "LIMIT ALL OFFSET", statement, flags=re.I)
    statement = re.sub(
        r"strftime\([\"']%Y-%m-%d[\"'],\s*([^,]+),\s*[\"']unixepoch[\"']\)",
        r"to_char(to_timestamp(\1), 'YYYY-MM-DD')",
        statement,
        flags=re.I,
    )
    ignored_insert = bool(re.match(r"INSERT\s+OR\s+IGNORE\s+INTO\b", statement, re.I))
    statement = re.sub(r"^INSERT\s+OR\s+IGNORE\s+INTO\b", "INSERT INTO", statement, flags=re.I)
    statement = statement.replace("?", "%s")
    if ignored_insert and " ON CONFLICT " not in statement.upper():
        statement += " ON CONFLICT DO NOTHING"
    return statement


class PostgresCursor:
    def __init__(self, cursor, lastrowid=None):
        self._cursor = cursor
        self.lastrowid = lastrowid

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        # sqlite3 cursors are iterable; callers use this when inspecting
        # schema metadata, so preserve that DB-API behavior for PostgreSQL.
        return iter(self._cursor)


class PostgresConnection:
    def __init__(self, connection):
        self._connection = connection

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type:
                self._connection.rollback()
            else:
                self._connection.commit()
        finally:
            self._connection.close()

    def execute(self, sql, parameters=()):
        statement = sql.strip()
        if statement.upper().startswith("BEGIN IMMEDIATE"):
            statement = "BEGIN"
        translated = postgres_sql(statement)
        is_event_insert = bool(re.match(r"INSERT\s+INTO\s+cl_events\b", translated, re.I))
        if is_event_insert:
            translated += " RETURNING event_id"
        cursor = self._connection.cursor()
        cursor.execute(translated, parameters)
        lastrowid = None
        if is_event_insert:
            returned = cursor.fetchone()
            lastrowid = returned[0] if returned else None
        return PostgresCursor(cursor, lastrowid)

    def executemany(self, sql, parameter_rows):
        cursor = self._connection.cursor()
        cursor.executemany(postgres_sql(sql), parameter_rows)
        return PostgresCursor(cursor)

    def executescript(self, script):
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)

    def backup(self, destination):
        raise RuntimeError("SQLite backup API is not available for PostgreSQL storage.")


def connect_postgres(database_url):
    try:
        import psycopg
    except ImportError as error:
        raise RuntimeError(
            "PostgreSQL storage needs the production extra: pip install '.[production]'"
        ) from error
    connection = psycopg.connect(database_url, row_factory=hybrid_row_factory, connect_timeout=8)
    return PostgresConnection(connection)


def connect_sqlite(database_path):
    connection = sqlite3.connect(str(database_path), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def database_engine(database_url=None):
    return "postgresql" if database_url else "sqlite"


def database_error_types(database_url=None):
    errors = [sqlite3.Error]
    if database_url:
        try:
            import psycopg
        except ImportError:
            pass
        else:
            errors.append(psycopg.Error)
    return tuple(errors)
