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
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS role VARCHAR(20)
                NOT NULL DEFAULT 'user'
            """)

            conn.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS user_code VARCHAR(6)
            """)

            missing_users = conn.execute(
                "SELECT id FROM users WHERE user_code IS NULL ORDER BY id"
            ).fetchall()

            for (existing_user_id,) in missing_users:
                while True:
                    candidate = str(100000 + secrets.randbelow(900000))
                    updated = conn.execute("""
                        UPDATE users
                        SET user_code = %s
                        WHERE id = %s
                          AND user_code IS NULL
                          AND NOT EXISTS (
                              SELECT 1 FROM users WHERE user_code = %s
                          )
                        RETURNING id
                    """, (candidate, existing_user_id, candidate)).fetchone()
                    if updated:
                        break

            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS users_user_code_unique
                ON users(user_code)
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

            conn.execute("""
                CREATE TABLE IF NOT EXISTS wallet_transactions (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id),
                    entry_type VARCHAR(10) NOT NULL
                        CHECK (entry_type IN ('credit', 'debit')),
                    category VARCHAR(30) NOT NULL,
                    amount_cents BIGINT NOT NULL CHECK (amount_cents > 0),
                    reference VARCHAR(120) UNIQUE,
                    description TEXT,
                    status VARCHAR(20) NOT NULL DEFAULT 'posted'
                        CHECK (status IN ('pending', 'posted', 'reversed')),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS wallet_user_history_idx
                ON wallet_transactions(user_id, created_at DESC)
            """)


            conn.execute("""
                CREATE TABLE IF NOT EXISTS admin_audit_logs (
                    id BIGSERIAL PRIMARY KEY,
                    admin_user_id BIGINT NOT NULL REFERENCES users(id),
                    target_user_id BIGINT NOT NULL REFERENCES users(id),
                    action VARCHAR(10) NOT NULL CHECK (action IN ('credit', 'debit')),
                    amount_cents BIGINT NOT NULL CHECK (amount_cents > 0),
                    reason TEXT NOT NULL,
                    reference VARCHAR(120) UNIQUE NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS admin_audit_target_idx
                ON admin_audit_logs(target_user_id, created_at DESC)
            """)

        schema_ready = True



def apply_wallet_transaction(user_id, entry_type, category,
                             amount_cents, reference, description=""):
    allowed_types = {"credit", "debit"}
    allowed_categories = {
        "deposit", "withdrawal", "ad_reward",
        "referral", "admin_adjustment", "refund"
    }

    if entry_type not in allowed_types:
        raise ValueError("Invalid transaction type")

    if category not in allowed_categories:
        raise ValueError("Invalid transaction category")

    if not isinstance(amount_cents, int) or amount_cents <= 0:
        raise ValueError("Amount must be a positive integer in cents")

    if not isinstance(reference, str) or not reference.strip():
        raise ValueError("Unique transaction reference is required")

    with get_db() as conn:
        if entry_type == "credit":
            row = conn.execute("""
                UPDATE users
                SET balance_cents = balance_cents + %s
                WHERE id = %s AND status = 'active'
                RETURNING balance_cents
            """, (amount_cents, user_id)).fetchone()
        else:
            row = conn.execute("""
                UPDATE users
                SET balance_cents = balance_cents - %s
                WHERE id = %s
                  AND status = 'active'
                  AND balance_cents >= %s
                RETURNING balance_cents
            """, (amount_cents, user_id, amount_cents)).fetchone()

        if not row:
            raise ValueError("User unavailable or insufficient balance")

        conn.execute("""
            INSERT INTO wallet_transactions
            (user_id, entry_type, category, amount_cents,
             reference, description)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (
            user_id, entry_type, category, amount_cents,
            reference.strip(), description
        ))

        return row[0]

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
            SELECT u.id, u.email, u.balance_cents, u.status, u.role, u.user_code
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
        "balance_cents": row[2],
        "role": row[4],
        "user_code": row[5]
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
            while True:
                code = str(100000 + secrets.randbelow(900000))
                row = conn.execute(
                    "INSERT INTO users (email, password_hash, user_code) "
                    "VALUES (%s, %s, %s) "
                    "ON CONFLICT (user_code) DO NOTHING "
                    "RETURNING id, email, user_code",
                    (email, password_hash, code)
                ).fetchone()
                if row:
                    break

        token = create_session(row[0])

        return jsonify({
            "ok": True,
            "message": "Account created",
            "token": token,
            "user": {
                "user_code": row[2],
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
            SELECT id, email, password_hash, balance_cents, status, user_code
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
            "user_code": row[5],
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
            "user_code": user["user_code"],
            "email": user["email"],
            "balance": f'{user["balance_cents"] / 100:.2f}'
        }
    })



@app.get("/api/wallet/history")
def wallet_history():
    user = authenticated_user()
    if not user:
        return error("Authentication required", 401)

    try:
        limit = int(request.args.get("limit", 50))
        limit = max(1, min(limit, 100))
    except (TypeError, ValueError):
        limit = 50

    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, entry_type, category, amount_cents,
                   reference, description, status, created_at
            FROM wallet_transactions
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT %s
        """, (user["id"], limit)).fetchall()

    transactions = [{
        "id": row[0],
        "type": row[1],
        "category": row[2],
        "amount": f"{row[3] / 100:.2f}",
        "reference": row[4],
        "description": row[5],
        "status": row[6],
        "created_at": row[7].isoformat()
    } for row in rows]

    return jsonify({
        "ok": True,
        "transactions": transactions
    })


@app.post("/api/admin/bootstrap")
def admin_bootstrap():
    expected = os.getenv("ADMIN_BOOTSTRAP_SECRET", "")
    data = request.get_json(silent=True) or {}
    supplied = data.get("secret", "")
    email = str(data.get("email", "")).strip().lower()

    if not expected or not isinstance(supplied, str):
        return error("Admin setup is unavailable", 403)

    if not secrets.compare_digest(supplied, expected):
        return error("Invalid setup secret", 403)

    with get_db() as conn:
        admin_count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'"
        ).fetchone()[0]

        if admin_count:
            return error("An admin account already exists", 409)

        row = conn.execute("""
            UPDATE users
            SET role = 'admin'
            WHERE email = %s AND role = 'user'
            RETURNING id, email, role, user_code
        """, (email,)).fetchone()

        if not row:
            return error("User account not found", 404)

    return jsonify({
        "ok": True,
        "message": "Admin account created",
        "user": {"user_code": row[3], "email": row[1], "role": row[2]}
    })



@app.get("/api/admin/me")
def admin_me():
    user = authenticated_user()

    if not user:
        return error("Authentication required", 401)

    if user.get("role") != "admin":
        return error("Admin access required", 403)

    return jsonify({
        "ok": True,
        "user": {
            "user_code": user["user_code"],
            "email": user["email"],
            "role": user["role"]
        }
    })


@app.get("/api/admin/users/<user_code>")
def admin_find_user(user_code):
    admin = authenticated_user()
    if not admin:
        return error("Authentication required", 401)
    if admin.get("role") != "admin":
        return error("Admin access required", 403)

    if not re.fullmatch(r"[0-9]{6}", user_code):
        return error("Enter a valid six-digit User ID")

    with get_db() as conn:
        row = conn.execute("""
            SELECT user_code, email, balance_cents, status, created_at
            FROM users
            WHERE user_code = %s
        """, (user_code,)).fetchone()

    if not row:
        return error("User not found", 404)

    return jsonify({
        "ok": True,
        "user": {
            "user_code": row[0],
            "email": row[1],
            "balance": f"{row[2] / 100:.2f}",
            "status": row[3],
            "created_at": row[4].isoformat()
        }
    })


@app.post("/api/admin/users/<user_code>/balance")
def admin_adjust_balance(user_code):
    admin = authenticated_user()
    if not admin:
        return error("Authentication required", 401)
    if admin.get("role") != "admin":
        return error("Admin access required", 403)

    if not re.fullmatch(r"[0-9]{6}", user_code):
        return error("Enter a valid six-digit User ID")

    data = request.get_json(silent=True) or {}
    action = data.get("action")
    amount_cents = data.get("amount_cents")
    reason = data.get("reason")
    idempotency_key = data.get("idempotency_key")

    if (not isinstance(idempotency_key, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", idempotency_key)):
        return error("A valid idempotency_key is required")

    if action not in ("credit", "debit"):
        return error("Action must be credit or debit")

    if (type(amount_cents) is not int
            or amount_cents < 1
            or amount_cents > 100000000):
        return error("Invalid amount in cents")

    if not isinstance(reason, str) or not 5 <= len(reason.strip()) <= 300:
        return error("Reason must be 5 to 300 characters")

    reference = "ADM-" + idempotency_key

    try:
        with get_db() as conn:
            target = conn.execute("""
                SELECT id, balance_cents
                FROM users
                WHERE user_code = %s AND status = 'active'
                FOR UPDATE
            """, (user_code,)).fetchone()

            if not target:
                return error("Active user not found", 404)

            target_id, old_balance = target

            if action == "debit" and old_balance < amount_cents:
                return error("Insufficient user balance", 400)

            if action == "credit":
                new_balance = old_balance + amount_cents
            else:
                new_balance = old_balance - amount_cents

            if new_balance > 9223372036854775807:
                return error("Balance limit exceeded", 400)

            conn.execute("""
                UPDATE users
                SET balance_cents = %s
                WHERE id = %s
            """, (new_balance, target_id))

            conn.execute("""
                INSERT INTO wallet_transactions
                (user_id, entry_type, category, amount_cents,
                 reference, description)
                VALUES (%s, %s, 'admin_adjustment', %s, %s, %s)
            """, (
                target_id, action, amount_cents, reference, reason.strip()
            ))

            conn.execute("""
                INSERT INTO admin_audit_logs
                (admin_user_id, target_user_id, action,
                 amount_cents, reason, reference)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                admin["id"], target_id, action,
                amount_cents, reason.strip(), reference
            ))

        return jsonify({
            "ok": True,
            "message": "Balance updated",
            "user_code": user_code,
            "previous_balance": f"{old_balance / 100:.2f}",
            "new_balance": f"{new_balance / 100:.2f}",
            "reference": reference
        })

    except psycopg.errors.UniqueViolation:
        return error("This adjustment request was already processed", 409)
    except Exception:
        app.logger.exception("Admin balance adjustment failed")
        return error("Balance adjustment failed", 500)


@app.get("/api/admin/audit-logs")
def admin_audit_logs():
    admin = authenticated_user()
    if not admin:
        return error("Authentication required", 401)
    if admin.get("role") != "admin":
        return error("Admin access required", 403)

    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 100))
    except (TypeError, ValueError):
        limit = 50

    with get_db() as conn:
        rows = conn.execute("""
            SELECT a.action, a.amount_cents, a.reason, a.reference,
                   a.created_at, u.user_code, u.email, ad.email
            FROM admin_audit_logs a
            JOIN users u ON u.id = a.target_user_id
            JOIN users ad ON ad.id = a.admin_user_id
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT %s
        """, (limit,)).fetchall()

    return jsonify({
        "ok": True,
        "logs": [{
            "action": r[0],
            "amount": f"{r[1] / 100:.2f}",
            "reason": r[2],
            "reference": r[3],
            "created_at": r[4].isoformat(),
            "user_code": r[5],
            "user_email": r[6],
            "admin_email": r[7]
        } for r in rows]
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
