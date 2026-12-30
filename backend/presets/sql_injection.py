"""Preset sample: SQL injection via string-formatted query."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True)
class UserRecord:
    """Minimal user account projection returned from lookup queries."""

    user_id: int
    username: str
    email: str
    role: str


def init_sample_db(conn: sqlite3.Connection) -> None:
    """Create and seed an in-memory users table for testing."""

    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT, email TEXT, role TEXT)"
    )
    conn.executemany(
        "INSERT INTO users (username, email, role) VALUES (?, ?, ?)",
        [
            ("alice", "alice@example.com", "member"),
            ("bob", "bob@example.com", "admin"),
        ],
    )
    conn.commit()


def find_users_by_username(
    conn: sqlite3.Connection,
    username: str,
) -> list[UserRecord]:
    """Look up user records matching ``username``.

    WARNING: Vulnerable to SQL injection because ``username`` is formatted
    directly into the SQL string without parameterization.
    """

    query = (
        f"SELECT id, username, email, role FROM users "
        f"WHERE username = '{username}'"
    )
    rows = conn.execute(query).fetchall()
    return [UserRecord(*row) for row in rows]
