
import sqlite3
import hashlib
import secrets
import hmac
import re

from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager


# DATABASE LOCATION
DB_PATH = Path(__file__).resolve().parent / "scamshield.db"


# ---------------- DATABASE CONNECTION ----------------

@contextmanager
def get_connection():

    conn = sqlite3.connect(
        DB_PATH,
        timeout=30
    )

    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")

        yield conn

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ---------------- INITIALISE DATABASE ----------------

def initialise_database():

    with get_connection() as conn:

        conn.execute("PRAGMA journal_mode = WAL")

        # USERS TABLE
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        # SCAN HISTORY TABLE
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                message TEXT,
                risk_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'UNKNOWN',
                warnings TEXT,
                detected_at TEXT,
                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        # CHECK EXISTING COLUMNS
        columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(scan_history)"
            ).fetchall()
        }

        # ADD MISSING COLUMNS AUTOMATICALLY

        required_columns = {
            "user_id": "INTEGER",
            "message": "TEXT",
            "risk_score": "INTEGER DEFAULT 0",
            "risk_level": "TEXT DEFAULT 'UNKNOWN'",
            "warnings": "TEXT",
            "detected_at": "TEXT"
        }

        for column, datatype in required_columns.items():

            if column not in columns:

                conn.execute(
                    f"ALTER TABLE scan_history "
                    f"ADD COLUMN {column} {datatype}"
                )

        # CREATE INDEX
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_history_user
            ON scan_history(user_id, id DESC)
        """)

        print("ScamShield database initialised successfully!")


# ---------------- PASSWORD HASHING ----------------

def hash_password(password):

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        260000
    )

    return salt.hex() + ":" + password_hash.hex()


def verify_password(password, stored_hash):

    try:

        salt_hex, original_hash = stored_hash.split(":")

        salt = bytes.fromhex(salt_hex)

        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            260000
        ).hex()

        return hmac.compare_digest(
            new_hash,
            original_hash
        )

    except (ValueError, TypeError, AttributeError):

        return False


# ---------------- CREATE USER ACCOUNT ----------------

def create_user(username, password):

    username = username.strip()

    if not re.fullmatch(
        r"[A-Za-z0-9_]{3,30}",
        username
    ):

        return False, (
            "Username must contain 3-30 characters "
            "using letters, numbers or underscores."
        )

    if len(password) < 8:

        return False, "Password must have at least 8 characters."

    if len(password) > 128:

        return False, "Password is too long."

    password_hash = hash_password(password)

    try:

        with get_connection() as conn:

            conn.execute("""
                INSERT INTO users
                (username, password_hash, created_at)
                VALUES (?, ?, ?)
            """, (
                username,
                password_hash,
                datetime.now(timezone.utc).isoformat()
            ))

        return True, "Account created successfully!"

    except sqlite3.IntegrityError:

        return False, "Username already exists!"


# ---------------- USER LOGIN ----------------

def authenticate_user(username, password):

    with get_connection() as conn:

        user = conn.execute("""
            SELECT id, username, password_hash
            FROM users
            WHERE username = ?
        """, (
            username.strip(),
        )).fetchone()

    if user is None:
        return None

    user_id, saved_username, saved_hash = user

    if verify_password(password, saved_hash):

        return {
            "id": user_id,
            "username": saved_username
        }

    return None


# ---------------- SAVE SCAN HISTORY ----------------

def save_scan(
    user_id,
    message,
    score,
    risk,
    warnings
):

    warning_text = " | ".join(warnings)

    with get_connection() as conn:

        conn.execute("""
            INSERT INTO scan_history (
                user_id,
                message,
                risk_score,
                risk_level,
                warnings,
                detected_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            message,
            score,
            risk,
            warning_text,
            datetime.now(timezone.utc).isoformat()
        ))


# ---------------- GET USER SCAN HISTORY ----------------

def get_history(user_id):

    with get_connection() as conn:

        history = conn.execute("""
            SELECT
                id,
                message,
                risk_score,
                risk_level,
                COALESCE(warnings, ''),
                COALESCE(detected_at, '')
            FROM scan_history
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 200
        """, (
            user_id,
        )).fetchall()

    return history


# ---------------- GET USER STATISTICS ----------------

def get_user_statistics(user_id):

    with get_connection() as conn:

        result = conn.execute("""
            SELECT
                COUNT(*),
                SUM(CASE WHEN risk_level = 'HIGH'
                    THEN 1 ELSE 0 END),
                SUM(CASE WHEN risk_level = 'MEDIUM'
                    THEN 1 ELSE 0 END),
                SUM(CASE WHEN risk_level = 'LOW'
                    THEN 1 ELSE 0 END)
            FROM scan_history
            WHERE user_id = ?
        """, (
            user_id,
        )).fetchone()

    return {
        "total_scans": result[0] or 0,
        "high_risk": result[1] or 0,
        "medium_risk": result[2] or 0,
        "low_risk": result[3] or 0
    }


# ---------------- DELETE USER HISTORY ----------------

def delete_user_history(user_id):

    with get_connection() as conn:

        conn.execute("""
            DELETE FROM scan_history
            WHERE user_id = ?
        """, (
            user_id,
        ))


# ---------------- DATABASE INITIALISATION ----------------

if __name__ == "__main__":

    initialise_database()

    print("Database ready!")
