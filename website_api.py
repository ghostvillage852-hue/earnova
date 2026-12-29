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

            conn.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS activation_status VARCHAR(20)
                NOT NULL DEFAULT 'active'
                CHECK (activation_status IN ('pending', 'active'))
            """)

            conn.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS referred_by BIGINT REFERENCES users(id)
            """)

            conn.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS balance_bdt_paisa BIGINT NOT NULL DEFAULT 0
            """)

            conn.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS preferred_currency VARCHAR(3) NOT NULL DEFAULT 'BDT'
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS platform_settings (
                    setting_key VARCHAR(60) PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_by BIGINT REFERENCES users(id),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                INSERT INTO platform_settings (setting_key, setting_value)
                VALUES ('activation_fee_bdt', '30'),
                       ('bkash_number', ''),
                       ('nagad_number', ''),
                       ('referral_reward_cents', '50'),
                       ('activation_bonus_bdt', '30'),
                       ('referral_reward_bdt', '60'),
                       ('minimum_withdrawal_bdt', '500')
                ON CONFLICT (setting_key) DO NOTHING
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS activation_payments (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id),
                    payment_method VARCHAR(10) NOT NULL
                        CHECK (payment_method IN ('bkash', 'nagad')),
                    sender_number VARCHAR(20) NOT NULL,
                    transaction_id VARCHAR(100) NOT NULL UNIQUE,
                    amount_bdt INTEGER NOT NULL CHECK (amount_bdt > 0),
                    status VARCHAR(20) NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'rejected')),
                    reviewed_by BIGINT REFERENCES users(id),
                    reviewed_at TIMESTAMPTZ,
                    review_note TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS one_pending_activation_per_user
                ON activation_payments(user_id)
                WHERE status = 'pending'
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS activation_payments_status_idx
                ON activation_payments(status, created_at DESC)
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
                CREATE TABLE IF NOT EXISTS bdt_wallet_transactions (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id),
                    entry_type VARCHAR(10) NOT NULL
                        CHECK (entry_type IN ('credit', 'debit')),
                    category VARCHAR(30) NOT NULL,
                    amount_paisa BIGINT NOT NULL CHECK (amount_paisa > 0),
                    reference VARCHAR(120) UNIQUE NOT NULL,
                    description TEXT,
                    status VARCHAR(20) NOT NULL DEFAULT 'posted'
                        CHECK (status IN ('pending', 'posted', 'reversed')),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS bdt_wallet_user_history_idx
                ON bdt_wallet_transactions(user_id, created_at DESC)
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

            conn.execute("""
                CREATE TABLE IF NOT EXISTS activation_audit_logs (
                    id BIGSERIAL PRIMARY KEY,
                    admin_user_id BIGINT NOT NULL REFERENCES users(id),
                    target_user_id BIGINT NOT NULL REFERENCES users(id),
                    activation_payment_id BIGINT NOT NULL UNIQUE
                        REFERENCES activation_payments(id),
                    action VARCHAR(10) NOT NULL
                        CHECK (action IN ('approved', 'rejected')),
                    review_note TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS referral_rewards (
                    id BIGSERIAL PRIMARY KEY,
                    referrer_user_id BIGINT NOT NULL REFERENCES users(id),
                    referred_user_id BIGINT NOT NULL UNIQUE REFERENCES users(id),
                    activation_payment_id BIGINT NOT NULL UNIQUE
                        REFERENCES activation_payments(id),
                    amount_cents BIGINT NOT NULL CHECK (amount_cents > 0),
                    wallet_transaction_id BIGINT UNIQUE
                        REFERENCES wallet_transactions(id),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                ALTER TABLE referral_rewards
                ADD COLUMN IF NOT EXISTS amount_paisa BIGINT
            """)

            conn.execute("""
                ALTER TABLE referral_rewards
                ALTER COLUMN amount_cents DROP NOT NULL
            """)

            conn.execute("""
                ALTER TABLE referral_rewards
                ADD COLUMN IF NOT EXISTS bdt_wallet_transaction_id BIGINT
                UNIQUE REFERENCES bdt_wallet_transactions(id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS referral_rewards_referrer_idx
                ON referral_rewards(referrer_user_id, created_at DESC)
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

def apply_bdt_wallet_credit(user_id, category, amount_paisa,
                            reference, description=""):
    if category not in {"activation_bonus", "referral", "admin_adjustment"}:
        raise ValueError("Invalid BDT wallet category")

    if not isinstance(amount_paisa, int) or amount_paisa <= 0:
        raise ValueError("Amount must be positive paisa")

    if not isinstance(reference, str) or not reference.strip():
        raise ValueError("Unique transaction reference is required")

    with get_db() as conn:
        existing = conn.execute("""
            SELECT id FROM bdt_wallet_transactions
            WHERE reference = %s
        """, (reference.strip(),)).fetchone()

        if existing:
            return False

        updated = conn.execute("""
            UPDATE users
            SET balance_bdt_paisa = balance_bdt_paisa + %s
            WHERE id = %s AND status = 'active'
            RETURNING id
        """, (amount_paisa, user_id)).fetchone()

        if not updated:
            raise ValueError("User unavailable")

        conn.execute("""
            INSERT INTO bdt_wallet_transactions
            (user_id, entry_type, category, amount_paisa,
             reference, description)
            VALUES (%s, 'credit', %s, %s, %s, %s)
        """, (
            user_id, category, amount_paisa,
            reference.strip(), description
        ))

    return True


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
            SELECT u.id, u.email, u.balance_cents, u.status, u.role,
                   u.user_code, u.activation_status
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
        "user_code": row[5],
        "activation_status": row[6]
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


@app.get("/sw.js")
def monetag_verification():
    return send_from_directory(BASE_DIR, "sw.js")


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
    referral_code = str(data.get("referral_code", "")).strip()
    if referral_code and not re.fullmatch(r"[0-9]{6}", referral_code):
        return error("Invalid referral code")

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
            referrer_id = None
            if referral_code:
                referrer = conn.execute("""
                    SELECT id FROM users
                    WHERE user_code = %s
                      AND status = 'active'
                      AND activation_status = 'active'
                """, (referral_code,)).fetchone()
                if not referrer:
                    return error("Referral code is invalid or inactive", 400)
                referrer_id = referrer[0]

            while True:
                code = str(100000 + secrets.randbelow(900000))
                row = conn.execute(
                    "INSERT INTO users "
                    "(email, password_hash, user_code, activation_status, referred_by) "
                    "VALUES (%s, %s, %s, 'pending', %s) "
                    "ON CONFLICT (user_code) DO NOTHING "
                    "RETURNING id, email, user_code",
                    (email, password_hash, code, referrer_id)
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
            "balance": f'{user["balance_cents"] / 100:.2f}',
            "balance_bdt": f'{user["balance_bdt_paisa"] / 100:.2f}',
            "preferred_currency": user["preferred_currency"],
            "activation_status": user["activation_status"]
        }
    })



@app.get("/api/activation/settings")
def activation_settings():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT setting_key, setting_value
            FROM platform_settings
            WHERE setting_key IN (
                'activation_fee_bdt', 'bkash_number', 'nagad_number'
            )
        """).fetchall()

    settings = {key: value for key, value in rows}

    return jsonify({
        "ok": True,
        "activation": {
            "fee_bdt": int(settings.get("activation_fee_bdt", "30")),
            "bkash_number": settings.get("bkash_number", ""),
            "nagad_number": settings.get("nagad_number", "")
        }
    })


@app.post("/api/activation/submit")
def submit_activation_payment():
    user = authenticated_user()
    if not user:
        return error("Authentication required", 401)

    if user["activation_status"] == "active":
        return error("Account is already activated", 409)

    data = request.get_json(silent=True) or {}
    method = str(data.get("payment_method", "")).strip().lower()
    sender = re.sub(r"[^0-9]", "", str(data.get("sender_number", "")))
    txid = str(data.get("transaction_id", "")).strip().upper()

    if method not in {"bkash", "nagad"}:
        return error("Select bKash or Nagad")

    if not re.fullmatch(r"01[3-9][0-9]{8}", sender):
        return error("Enter a valid Bangladeshi mobile number")

    if not re.fullmatch(r"[A-Z0-9_-]{6,100}", txid):
        return error("Transaction ID must be 6-100 valid characters")

    try:
        with get_db() as conn:
            setting = conn.execute("""
                SELECT setting_value
                FROM platform_settings
                WHERE setting_key = 'activation_fee_bdt'
            """).fetchone()

            fee = int(setting[0]) if setting else 30
            if fee < 1 or fee > 100000:
                return error("Activation fee is not configured correctly", 503)

            receiver_key = "bkash_number" if method == "bkash" else "nagad_number"
            receiver = conn.execute("""
                SELECT setting_value FROM platform_settings
                WHERE setting_key = %s
            """, (receiver_key,)).fetchone()

            if not receiver or not receiver[0]:
                return error("This payment method is not configured yet", 503)

            row = conn.execute("""
                INSERT INTO activation_payments (
                    user_id, payment_method, sender_number,
                    transaction_id, amount_bdt
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, status, amount_bdt, created_at
            """, (user["id"], method, sender, txid, fee)).fetchone()

        return jsonify({
            "ok": True,
            "message": "Payment request submitted for admin verification",
            "payment": {
                "request_id": row[0],
                "status": row[1],
                "amount_bdt": row[2],
                "created_at": row[3].isoformat()
            }
        }), 201

    except psycopg.errors.UniqueViolation:
        return error(
            "This transaction ID was already submitted or you already have a pending request",
            409
        )
    except Exception:
        app.logger.exception("Activation payment submission failed")
        return error("Could not submit payment request", 500)


@app.get("/api/referral/me")
def referral_me():
    user = authenticated_user()
    if not user:
        return error("Authentication required", 401)

    try:
        with get_db() as conn:
            stats = conn.execute("""
                SELECT
                    (SELECT COUNT(*) FROM users
                     WHERE referred_by = %s),
                    (SELECT COUNT(*) FROM referral_rewards
                     WHERE referrer_user_id = %s
                       AND amount_paisa IS NOT NULL),
                    (SELECT COALESCE(SUM(amount_paisa), 0)
                     FROM referral_rewards
                     WHERE referrer_user_id = %s
                       AND amount_paisa IS NOT NULL)
            """, (user["id"], user["id"], user["id"])).fetchone()

            setting = conn.execute("""
                SELECT setting_value
                FROM platform_settings
                WHERE setting_key = 'referral_reward_bdt'
            """).fetchone()

        reward_taka = int(setting[0]) if setting else 60

        return jsonify({
            "ok": True,
            "referral": {
                "referral_code": user["user_code"],
                "total_invites": stats[0],
                "activated_referrals": stats[1],
                "total_rewards": f"{stats[2] / 100:.2f}",
                "reward_per_activation": str(reward_taka),
                "currency": "BDT"
            }
        })

    except Exception:
        app.logger.exception("Referral information failed")
        return error("Could not load referral information", 500)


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
            SELECT currency, id, entry_type, category, amount_minor,
                   reference, description, status, created_at
            FROM (
                SELECT
                    'USD' AS currency, id, entry_type, category,
                    amount_cents AS amount_minor,
                    reference, description, status, created_at
                FROM wallet_transactions
                WHERE user_id = %s

                UNION ALL

                SELECT
                    'BDT' AS currency, id, entry_type, category,
                    amount_paisa AS amount_minor,
                    reference, description, status, created_at
                FROM bdt_wallet_transactions
                WHERE user_id = %s
            ) AS combined_transactions
            ORDER BY created_at DESC, id DESC
            LIMIT %s
        """, (user["id"], user["id"], limit)).fetchall()

    transactions = [{
        "currency": row[0],
        "id": row[1],
        "type": row[2],
        "category": row[3],
        "amount": f"{row[4] / 100:.2f}",
        "reference": row[5],
        "description": row[6],
        "status": row[7],
        "created_at": row[8].isoformat()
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


def require_admin():
    user = authenticated_user()
    if not user:
        return None, error("Authentication required", 401)
    if user.get("role") != "admin":
        return None, error("Admin access required", 403)
    return user, None


@app.get("/api/admin/referral/settings")
def admin_referral_settings():
    admin, failure = require_admin()
    if failure:
        return failure

    with get_db() as conn:
        row = conn.execute("""
            SELECT setting_value
            FROM platform_settings
            WHERE setting_key = 'referral_reward_bdt'
        """).fetchone()

    taka = int(row[0]) if row else 60
    return jsonify({
        "ok": True,
        "referral": {
            "reward_bdt": taka
        }
    })


@app.put("/api/admin/referral/settings")
def update_admin_referral_settings():
    admin, failure = require_admin()
    if failure:
        return failure

    data = request.get_json(silent=True) or {}
    amount = str(data.get("reward_bdt", "")).strip()

    if not re.fullmatch(r"[1-9][0-9]{0,4}", amount):
        return error("Enter a valid BDT reward amount")

    taka = int(amount)
    if taka < 1 or taka > 100000:
        return error("Reward must be between ৳1 and ৳100000")

    with get_db() as conn:
        conn.execute("""
            INSERT INTO platform_settings (setting_key, setting_value)
            VALUES ('referral_reward_bdt', %s)
            ON CONFLICT (setting_key)
            DO UPDATE SET setting_value = EXCLUDED.setting_value
        """, (str(taka),))

    return jsonify({
        "ok": True,
        "message": "Referral reward updated",
        "reward_bdt": taka
    })


@app.get("/api/admin/activation/settings")
def admin_activation_settings():
    admin, failure = require_admin()
    if failure:
        return failure

    with get_db() as conn:
        rows = conn.execute("""
            SELECT setting_key, setting_value
            FROM platform_settings
            WHERE setting_key IN (
                'activation_fee_bdt', 'bkash_number', 'nagad_number'
            )
        """).fetchall()

    settings = {key: value for key, value in rows}
    return jsonify({
        "ok": True,
        "activation": {
            "fee_bdt": int(settings.get("activation_fee_bdt", "30")),
            "bkash_number": settings.get("bkash_number", ""),
            "nagad_number": settings.get("nagad_number", "")
        }
    })


@app.put("/api/admin/activation/settings")
def update_admin_activation_settings():
    admin, failure = require_admin()
    if failure:
        return failure

    data = request.get_json(silent=True) or {}
    fee = data.get("fee_bdt")
    bkash = str(data.get("bkash_number", "")).strip()
    nagad = str(data.get("nagad_number", "")).strip()

    if isinstance(fee, bool) or not isinstance(fee, int) or not 1 <= fee <= 100000:
        return error("Activation fee must be between 1 and 100000 BDT")

    for label, number in (("bKash", bkash), ("Nagad", nagad)):
        if number and not re.fullmatch(r"01[3-9][0-9]{8}", number):
            return error(f"Enter a valid {label} number")

    with get_db() as conn:
        for key, value in (
            ("activation_fee_bdt", str(fee)),
            ("bkash_number", bkash),
            ("nagad_number", nagad)
        ):
            conn.execute("""
                INSERT INTO platform_settings (
                    setting_key, setting_value, updated_by, updated_at
                )
                VALUES (%s, %s, %s, NOW())
                ON CONFLICT (setting_key) DO UPDATE SET
                    setting_value = EXCLUDED.setting_value,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = NOW()
            """, (key, value, admin["id"]))

    return jsonify({"ok": True, "message": "Activation settings saved"})


@app.get("/api/admin/activation/requests")
def admin_activation_requests():
    admin, failure = require_admin()
    if failure:
        return failure

    status = request.args.get("status", "pending").strip().lower()
    if status not in {"pending", "approved", "rejected"}:
        return error("Invalid request status")

    with get_db() as conn:
        rows = conn.execute("""
            SELECT p.id, u.user_code, u.email, p.payment_method,
                   p.sender_number, p.transaction_id, p.amount_bdt,
                   p.status, p.created_at, p.review_note
            FROM activation_payments p
            JOIN users u ON u.id = p.user_id
            WHERE p.status = %s
            ORDER BY p.created_at ASC
            LIMIT 100
        """, (status,)).fetchall()

    requests_list = [{
        "request_id": row[0],
        "user_code": row[1],
        "email": row[2],
        "payment_method": row[3],
        "sender_number": row[4],
        "transaction_id": row[5],
        "amount_bdt": row[6],
        "status": row[7],
        "created_at": row[8].isoformat(),
        "review_note": row[9]
    } for row in rows]

    return jsonify({"ok": True, "requests": requests_list})


@app.post("/api/admin/activation/requests/<int:request_id>/review")
def admin_review_activation(request_id):
    admin, failure = require_admin()
    if failure:
        return failure

    if request_id < 1:
        return error("Invalid request ID")

    data = request.get_json(silent=True) or {}
    decision = str(data.get("decision", "")).strip().lower()
    note = str(data.get("note", "")).strip()

    if decision not in {"approve", "reject"}:
        return error("Decision must be approve or reject")

    if len(note) > 500:
        return error("Review note must be 500 characters or less")

    new_status = "approved" if decision == "approve" else "rejected"

    try:
        with get_db() as conn:
            payment = conn.execute("""
                SELECT id, user_id, status
                FROM activation_payments
                WHERE id = %s
                FOR UPDATE
            """, (request_id,)).fetchone()

            if not payment:
                return error("Payment request not found", 404)

            if payment[2] != "pending":
                return error("This payment request has already been reviewed", 409)

            conn.execute("""
                UPDATE activation_payments
                SET status = %s,
                    reviewed_by = %s,
                    reviewed_at = NOW(),
                    review_note = %s
                WHERE id = %s
            """, (new_status, admin["id"], note or None, request_id))

            if decision == "approve":
                conn.execute("""
                    UPDATE users
                    SET activation_status = 'active'
                    WHERE id = %s
                """, (payment[1],))

                bonus_setting = conn.execute("""
                    SELECT setting_value
                    FROM platform_settings
                    WHERE setting_key = 'activation_bonus_bdt'
                """).fetchone()

                bonus_taka = int(bonus_setting[0]) if bonus_setting else 30
                if bonus_taka < 0 or bonus_taka > 100000:
                    raise ValueError("Invalid activation bonus setting")

                if bonus_taka > 0:
                    bonus_row = conn.execute("""
                        INSERT INTO bdt_wallet_transactions
                        (user_id, entry_type, category, amount_paisa,
                         reference, description)
                        VALUES (%s, 'credit', 'activation_bonus', %s, %s, %s)
                        ON CONFLICT (reference) DO NOTHING
                        RETURNING id
                    """, (
                        payment[1],
                        bonus_taka * 100,
                        f"activation_bonus:{request_id}",
                        "One-time account activation bonus"
                    )).fetchone()

                    if bonus_row:
                        conn.execute("""
                            UPDATE users
                            SET balance_bdt_paisa = balance_bdt_paisa + %s
                            WHERE id = %s
                        """, (bonus_taka * 100, payment[1]))

                referred = conn.execute("""
                    SELECT referred_by
                    FROM users
                    WHERE id = %s
                    FOR UPDATE
                """, (payment[1],)).fetchone()

                if referred and referred[0]:
                    setting = conn.execute("""
                        SELECT setting_value
                        FROM platform_settings
                        WHERE setting_key = 'referral_reward_bdt'
                    """).fetchone()

                    reward_taka = int(setting[0]) if setting else 60
                    if reward_taka <= 0 or reward_taka > 100000:
                        raise ValueError("Invalid BDT referral reward setting")

                    reward_paisa = reward_taka * 100

                    credited = conn.execute("""
                        SELECT id
                        FROM users
                        WHERE id = %s
                          AND status = 'active'
                          AND activation_status = 'active'
                        FOR UPDATE
                    """, (referred[0],)).fetchone()

                    if credited:
                        reward_record = conn.execute("""
                            INSERT INTO referral_rewards
                            (referrer_user_id, referred_user_id,
                             activation_payment_id, amount_paisa)
                            VALUES (%s, %s, %s, %s)
                            ON CONFLICT DO NOTHING
                            RETURNING id
                        """, (
                            referred[0], payment[1], request_id,
                            reward_paisa
                        )).fetchone()

                        if reward_record:
                            wallet_row = conn.execute("""
                                INSERT INTO bdt_wallet_transactions
                                (user_id, entry_type, category, amount_paisa,
                                 reference, description)
                                VALUES (%s, 'credit', 'referral', %s, %s, %s)
                                ON CONFLICT (reference) DO NOTHING
                                RETURNING id
                            """, (
                                referred[0],
                                reward_paisa,
                                f"referral_bdt_activation:{request_id}",
                                "BDT referral reward for activated member"
                            )).fetchone()

                            if not wallet_row:
                                raise ValueError("Referral transaction already exists")

                            conn.execute("""
                                UPDATE referral_rewards
                                SET bdt_wallet_transaction_id = %s
                                WHERE id = %s
                            """, (wallet_row[0], reward_record[0]))

                            conn.execute("""
                                UPDATE users
                                SET balance_bdt_paisa = balance_bdt_paisa + %s
                                WHERE id = %s
                            """, (reward_paisa, referred[0]))

            conn.execute("""
                INSERT INTO activation_audit_logs
                (admin_user_id, target_user_id, activation_payment_id,
                 action, review_note)
                VALUES (%s, %s, %s, %s, %s)
            """, (
                admin["id"], payment[1], request_id,
                new_status, note or None
            ))

        return jsonify({
            "ok": True,
            "message": "Payment request " + new_status,
            "request_id": request_id,
            "status": new_status
        })

    except Exception:
        app.logger.exception("Activation review failed")
        return error("Could not review payment request", 500)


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
                WHERE user_code = %s
                  AND status = 'active'
                  AND activation_status = 'active'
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
