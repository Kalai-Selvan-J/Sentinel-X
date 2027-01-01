"""Account credential and session storage for Secure-Scope."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import hmac
import os
import secrets
import sqlite3
import uuid

ROOT = Path(__file__).resolve().parent.parent
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
LOCAL_DB_PATH = ROOT / "data" / "accounts.db"
PASSWORD_ITERATIONS = 600_000
SESSION_DAYS = 7


def _connect():
    if DATABASE_URL:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("Install the PostgreSQL driver from requirements.txt.") from exc
        return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=8)
    LOCAL_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(LOCAL_DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _execute(db, sql, params=()):
    if DATABASE_URL:
        sql = sql.replace("?", "%s")
    return db.execute(sql, params)


def _now():
    return datetime.now(timezone.utc)


def _stamp(value):
    return value.isoformat(timespec="seconds")


def initialize():
    with _connect() as db:
        _execute(db, """CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            iterations INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )""")
        _execute(db, """CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        _execute(db, "CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at)")
        _execute(db, """CREATE TABLE IF NOT EXISTS password_resets (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        _execute(db, "CREATE INDEX IF NOT EXISTS password_resets_expiry_idx ON password_resets(expires_at)")


def normalize_email(email):
    return str(email).strip().lower()


def hash_password(password, salt_hex=None, iterations=PASSWORD_ITERATIONS):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    return salt.hex(), digest.hex(), iterations


def create_user(name, email, password):
    user_id = uuid.uuid4().hex
    salt, password_hash, iterations = hash_password(password)
    try:
        with _connect() as db:
            _execute(db, "INSERT INTO users(id,name,email,salt,password_hash,iterations,created_at) VALUES(?,?,?,?,?,?,?)",
                     (user_id, name, normalize_email(email), salt, password_hash, iterations, _stamp(_now())))
    except Exception as exc:
        if getattr(exc, "sqlstate", None) == "23505" or isinstance(exc, sqlite3.IntegrityError):
            raise ValueError("An account with that email already exists. Try signing in.") from exc
        raise
    return {"id": user_id, "name": name, "email": normalize_email(email)}


def verify_user(email, password):
    normalized = normalize_email(email)
    with _connect() as db:
        user = _execute(db, "SELECT id,name,email,salt,password_hash,iterations FROM users WHERE email=?", (normalized,)).fetchone()
    if user is None:
        # Keep the common invalid-login path close in cost to a real password check.
        hash_password(password, "00112233445566778899aabbccddeeff")
        return None
    _, candidate, _ = hash_password(password, user["salt"], int(user["iterations"]))
    if not hmac.compare_digest(candidate, user["password_hash"]):
        return None
    return {"id": user["id"], "name": user["name"], "email": user["email"]}


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    now = _now()
    expires = now + timedelta(days=SESSION_DAYS)
    with _connect() as db:
        _execute(db, "DELETE FROM sessions WHERE expires_at < ?", (_stamp(now),))
        _execute(db, "INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",
                 (token_hash, user_id, _stamp(expires), _stamp(now)))
    return token, expires


def find_session(token):
    if not token or len(token) > 256:
        return None
    token_hash = hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()
    with _connect() as db:
        row = _execute(db, """SELECT users.id,users.name,users.email,sessions.expires_at
                               FROM sessions JOIN users ON users.id=sessions.user_id
                               WHERE sessions.token_hash=?""", (token_hash,)).fetchone()
        if row is None:
            return None
        if row["expires_at"] <= _stamp(_now()):
            _execute(db, "DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            return None
    return {"id": row["id"], "name": row["name"], "email": row["email"]}


def delete_session(token):
    if not token:
        return
    token_hash = hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()
    with _connect() as db:
        _execute(db, "DELETE FROM sessions WHERE token_hash=?", (token_hash,))




def create_password_reset(email):
    """Create a short-lived, single-use reset token; return it only to the mail sender."""
    normalized = normalize_email(email)
    with _connect() as db:
        user = _execute(db, "SELECT id,name,email FROM users WHERE email=?", (normalized,)).fetchone()
        if user is None:
            return None
        now = _now()
        _execute(db, "DELETE FROM password_resets WHERE user_id=? OR expires_at < ?",
                 (user["id"], _stamp(now)))
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires = now + timedelta(minutes=30)
        _execute(db, "INSERT INTO password_resets(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",
                 (token_hash, user["id"], _stamp(expires), _stamp(now)))
    return {"token": token, "user": {"id": user["id"], "name": user["name"], "email": user["email"]}}


def reset_password(token, new_password):
    """Consume a valid reset token, change the password, and revoke every session."""
    if not isinstance(token, str) or not token or len(token) > 256:
        return False
    token_hash = hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()
    salt, password_hash, iterations = hash_password(new_password)
    now = _stamp(_now())
    with _connect() as db:
        row = _execute(db, "SELECT user_id,expires_at FROM password_resets WHERE token_hash=?",
                        (token_hash,)).fetchone()
        if row is None or row["expires_at"] <= now:
            _execute(db, "DELETE FROM password_resets WHERE token_hash=?", (token_hash,))
            return False
        _execute(db, "UPDATE users SET salt=?,password_hash=?,iterations=? WHERE id=?",
                 (salt, password_hash, iterations, row["user_id"]))
        _execute(db, "DELETE FROM password_resets WHERE user_id=?", (row["user_id"],))
        _execute(db, "DELETE FROM sessions WHERE user_id=?", (row["user_id"],))
    return True


def change_password(user_id, current_password, new_password):
    """Verify the current password, update it, and revoke all existing sessions."""
    with _connect() as db:
        user = _execute(db, "SELECT id,email,salt,password_hash,iterations FROM users WHERE id=?",
                        (user_id,)).fetchone()
        if user is None:
            return False
        _, candidate, _ = hash_password(current_password, user["salt"], int(user["iterations"]))
        if not hmac.compare_digest(candidate, user["password_hash"]):
            return False
        salt, password_hash, iterations = hash_password(new_password)
        _execute(db, "UPDATE users SET salt=?,password_hash=?,iterations=? WHERE id=?",
                 (salt, password_hash, iterations, user_id))
        _execute(db, "DELETE FROM sessions WHERE user_id=?", (user_id,))
        _execute(db, "DELETE FROM password_resets WHERE user_id=?", (user_id,))
    return True
