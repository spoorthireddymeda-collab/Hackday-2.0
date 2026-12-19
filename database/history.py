
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).resolve().parent / "scamshield.db"


def get_connection():
    return sqlite3.connect(DB_PATH)


def initialise_database():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                detected_at TEXT NOT NULL
            )
        """)


def save_scan(message, score, risk):
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO scan_history
            (message, risk_score, risk_level, detected_at)
            VALUES (?, ?, ?, ?)
        """, (
            message,
            score,
            risk,
            datetime.now(timezone.utc).isoformat()
        ))


def get_history():
    with get_connection() as conn:
        return conn.execute("""
            SELECT id, message, risk_score, risk_level, detected_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()
