import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "metadata" / "metadata.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    return conn


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS samples (
            sample_id TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            filename TEXT NOT NULL,
            uploaded_at TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            status TEXT NOT NULL
        )
        """
    )

    conn.commit()
    conn.close()


def insert_sample(
    sample_id: str,
    sha256: str,
    filename: str,
    uploaded_at: str,
    storage_path: str,
    status: str,
    owner: str | None = None,
):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        INSERT INTO samples (
            sample_id,
            sha256,
            filename,
            uploaded_at,
            storage_path,
            status,
            owner
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (sample_id, sha256, filename, uploaded_at, storage_path, status, owner),
    )

    conn.commit()
    conn.close()


def get_sample_by_id(sample_id: str):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT sample_id, sha256, filename, uploaded_at, storage_path, status, owner
        FROM samples
        WHERE sample_id = ?
        """,
        (sample_id,),
    )

    row = cur.fetchone()
    conn.close()
    return row


def update_sample_status(sample_id: str, status: str) -> int:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        UPDATE samples
        SET status = ?
        WHERE sample_id = ?
        """,
        (status, sample_id),
    )

    updated = cur.rowcount
    conn.commit()
    conn.close()
    return updated


def list_samples(limit: int = 20):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT sample_id, sha256, filename, uploaded_at, storage_path, status
        FROM samples
        ORDER BY uploaded_at DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cur.fetchall()
    conn.close()
    return rows


def _owner_filter(owners, query):
    where, params = [], []
    if owners is not None:
        if not owners:
            return "WHERE 0", []
        where.append(f"owner IN ({','.join('?' * len(owners))})")
        params.extend(owners)
    if query and query.strip():
        where.append("(filename LIKE ? OR sample_id LIKE ?)")
        keyword = f"%{query.strip()}%"
        params.extend([keyword, keyword])
    return ("WHERE " + " AND ".join(where)) if where else "", params


def count_samples(query: str | None = None, owners=None) -> int:
    clause, params = _owner_filter(owners, query)
    conn = get_connection()
    total = conn.execute(f"SELECT COUNT(*) FROM samples {clause}", params).fetchone()[0]
    conn.close()
    return total


def list_samples_paginated(limit: int, offset: int, query: str | None = None, owners=None):
    clause, params = _owner_filter(owners, query)
    conn = get_connection()
    rows = conn.execute(
        f"""
        SELECT sample_id, sha256, filename, uploaded_at, storage_path, status
        FROM samples
        {clause}
        ORDER BY uploaded_at DESC
        LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    conn.close()
    return rows
