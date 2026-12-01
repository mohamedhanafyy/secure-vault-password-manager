"""SQLite database layer for Secure Vault."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass
class VaultEntry:
    id: int
    site: str
    username: str
    nonce: bytes
    encrypted_password: bytes
    notes: str


class VaultDatabase:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self._create_tables()

    def _create_tables(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vault_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                username TEXT NOT NULL,
                nonce BLOB NOT NULL,
                encrypted_password BLOB NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def get_metadata(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    def set_metadata(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO metadata(key, value) VALUES(?, ?)",
            (key, value),
        )
        self.conn.commit()

    def is_initialized(self) -> bool:
        return self.get_metadata("salt") is not None and self.get_metadata("verifier") is not None

    def add_entry(self, site: str, username: str, nonce: bytes, encrypted_password: bytes, notes: str = "") -> int:
        cur = self.conn.execute(
            """
            INSERT INTO vault_entries(site, username, nonce, encrypted_password, notes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (site, username, nonce, encrypted_password, notes),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def update_entry(self, entry_id: int, site: str, username: str, nonce: bytes, encrypted_password: bytes, notes: str = "") -> None:
        self.conn.execute(
            """
            UPDATE vault_entries
            SET site = ?, username = ?, nonce = ?, encrypted_password = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (site, username, nonce, encrypted_password, notes, entry_id),
        )
        self.conn.commit()

    def delete_entry(self, entry_id: int) -> None:
        self.conn.execute("DELETE FROM vault_entries WHERE id = ?", (entry_id,))
        self.conn.commit()

    def list_entries(self, search: str = "") -> list[VaultEntry]:
        if search:
            pattern = f"%{search}%"
            rows = self.conn.execute(
                """
                SELECT * FROM vault_entries
                WHERE site LIKE ? OR username LIKE ? OR notes LIKE ?
                ORDER BY site ASC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM vault_entries ORDER BY site ASC").fetchall()

        return [
            VaultEntry(
                id=int(row["id"]),
                site=str(row["site"]),
                username=str(row["username"]),
                nonce=bytes(row["nonce"]),
                encrypted_password=bytes(row["encrypted_password"]),
                notes=str(row["notes"] or ""),
            )
            for row in rows
        ]

    def get_entry(self, entry_id: int) -> VaultEntry | None:
        row = self.conn.execute("SELECT * FROM vault_entries WHERE id = ?", (entry_id,)).fetchone()
        if row is None:
            return None
        return VaultEntry(
            id=int(row["id"]),
            site=str(row["site"]),
            username=str(row["username"]),
            nonce=bytes(row["nonce"]),
            encrypted_password=bytes(row["encrypted_password"]),
            notes=str(row["notes"] or ""),
        )
