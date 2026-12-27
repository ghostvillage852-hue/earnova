import os
import re
import hashlib
import secrets
import threading
from datetime import datetime, timedelta, timezone

import bcrypt
import psycopg
from flask import Flask, request, jsonify, send_from_directory

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE_URL = os.getenv("DATABASE_URL", "")
SESSION_DAYS = 7

schema_ready = False
schema_lock = threading.Lock()


def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL)


def ensure_schema():
    global schema_ready

    if schema_ready:
        return

    with schema_lock:
        if schema_ready:
            return

        with get_db() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    email VARCHAR(254) UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    balance_cents BIGINT NOT NULL DEFAULT 0,
                    status VARCHAR(20) NOT NULL DEFAULT 'active',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS user_sessions (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id)
                        ON DELETE CASCADE,
                    token_hash CHAR(64) UNIQUE NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS sessions_user_idx
                ON user_sessions(user_id)
            """)

        schema_ready = True


def error(message, status=400):
    return jsonify({"ok": False, "error": message}), status


def create_session(user_id):
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)

    with get_db() as conn:
        conn.execute("""
            INSERT INTO user_sessions (user_id, token_hash, expires_at)
            VALUES (%s, %s, %s)
        """, (user_id, token_hash, expires))

    return token


def authenticated_user():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None

    token = header[7:].strip()
    if not token or len(token) > 200:
        return None

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_db() as conn:
        row = conn.execute("""
            SELECT u.id, u.email, u.balance_cents, u.status
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s
              AND s.expires_at > NOW()
        """, (token_hash,)).fetchone()

    if not row or row[3] != "active":
        return None

    return {
        "id": row[0],
        "email": row[1],
        "balance_cents": row[2]
    }


@app.before_request
def prepare_database():
    try:
        ensure_schema()
    except Exception:
        app.logger.exception("Database initialization failed")
        return error("Database is not configured or unavailable", 503)


@app.get("/")
def home():
    return send_from_directory(BASE_DIR, "website.html")


@app.get("/health")
def health():
    try:
        with get_db() as conn:
            conn.execute("SELECT 1")
        return jsonify({"ok": True, "database": "connected"})
    except Exception:
        app.logger.exception("Health check failed")
        return error("Database unavailable", 503)


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not isinstance(password, str):
        return error("Invalid password")

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return error("Enter a valid email address")

    if len(email) > 254:
        return error("Email is too long")

    if len(password) < 8 or len(password) > 72:
        return error("Password must be 8–72 characters")

    password_hash = bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt(rounds=12)
    ).decode()

    try:
        with get_db() as conn:
            row = conn.execute("""
                INSERT INTO users (email, password_hash)
                VALUES (%s, %s)
                RETURNING id, email
            """, (email, password_hash)).fetchone()

        token = create_session(row[0])

        return jsonify({
            "ok": True,
            "message": "Account created",
            "token": token,
            "user": {
                "id": row[0],
                "email": row[1],
                "balance": "0.00"
            }
        }), 201

    except psycopg.errors.UniqueViolation:
        return error("An account with this email already exists", 409)
    except Exception:
        app.logger.exception("Registration failed")
        return error("Registration failed", 500)


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not isinstance(password, str) or not email:
        return error("Email and password are required")

    with get_db() as conn:
        row = conn.execute("""
            SELECT id, email, password_hash, balance_cents, status
            FROM users WHERE email = %s
        """, (email,)).fetchone()

    if not row:
        return error("Invalid email or password", 401)

    try:
        valid = bcrypt.checkpw(
            password.encode(),
            row[2].encode()
        )
    except ValueError:
        valid = False

    if not valid:
        return error("Invalid email or password", 401)

    if row[4] != "active":
        return error("Account is not active", 403)

    token = create_session(row[0])

    return jsonify({
        "ok": True,
        "token": token,
        "user": {
            "id": row[0],
            "email": row[1],
            "balance": f"{row[3] / 100:.2f}"
        }
    })


@app.get("/api/auth/me")
def me():
    user = authenticated_user()
    if not user:
        return error("Authentication required", 401)

    return jsonify({
        "ok": True,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "balance": f'{user["balance_cents"] / 100:.2f}'
        }
    })


@app.post("/api/auth/logout")
def logout():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return error("Authentication required", 401)

    token = header[7:].strip()
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_db() as conn:
        conn.execute("""
            DELETE FROM user_sessions WHERE token_hash = %s
        """, (token_hash,))

    return jsonify({"ok": True, "message": "Logged out"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)))
