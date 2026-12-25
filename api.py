import os
import hmac
import hashlib
import sqlite3
import json
import time
from datetime import datetime
from urllib.parse import parse_qsl

from flask import Flask, request, jsonify

# Keep this file in the same folder as bot.py and referral.db.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE_DIR, "referral.db")

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))

MONTHLY_BUDGET = 1_000_000
ACTIVATION_FEE = 50
REFERRAL_BONUS = 100
MIN_WITHDRAW = 1000
REQUIRED_REFERRALS = 10

app = Flask(__name__)


def connect():
    con = sqlite3.connect(DB, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=15000")
    return con


def now():
    return datetime.now().isoformat(timespec="seconds")


def month_start():
    return datetime.now().strftime("%Y-%m") + "-01"


def budget_used(con):
    start = month_start()
    paid = con.execute(
        "SELECT COALESCE(SUM(amount),0) FROM withdrawals "
        "WHERE status='paid' AND created>=?", (start,)
    ).fetchone()[0]
    pending = con.execute(
        "SELECT COALESCE(SUM(amount),0) FROM withdrawals "
        "WHERE status='pending' AND created>=?", (start,)
    ).fetchone()[0]
    revenue = con.execute(
        "SELECT COALESCE(SUM(amount),0) FROM ledger "
        "WHERE reason='activation' AND created>=?", (start,)
    ).fetchone()[0]
    return max(0, paid + pending - revenue)


def verify_telegram_init_data(init_data):
    """Validate Telegram Mini App initData; never trust initDataUnsafe alone."""
    if not BOT_TOKEN or not init_data:
        return None

    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", None)
        if not received_hash:
            return None

        auth_date = int(pairs.get("auth_date", "0"))
        if auth_date <= 0 or time.time() - auth_date > 86400 or auth_date > time.time() + 60:
            return None

        data_check_string = "\n".join(
            f"{key}={value}" for key, value in sorted(pairs.items())
        )
        secret_key = hmac.new(
            b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256
        ).digest()
        calculated_hash = hmac.new(
            secret_key, data_check_string.encode(), hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(calculated_hash, received_hash):
            return None

        user_data = json.loads(pairs.get("user", "{}"))
        user_id = int(user_data["id"])
        return {"id": user_id, "user": user_data}
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def current_user():
    init_data = request.headers.get("X-Telegram-Init-Data", "")
    return verify_telegram_init_data(init_data)


def require_user():
    identity = current_user()
    if not identity:
        return None, (jsonify({"ok": False, "error": "Telegram verification failed. Open this app inside Telegram."}), 401)
    return identity, None


@app.get("/")
def health():
    return jsonify({
        "ok": True,
        "service": "Earnova API",
        "message": "API is running. Open the Mini App inside Telegram."
    })


@app.get("/api/me")
def api_me():
    identity, error = require_user()
    if error:
        return error

    uid = identity["id"]
    con = connect()
    user = con.execute(
        "SELECT tg_id, active, balance, referrals FROM users WHERE tg_id=?",
        (uid,)
    ).fetchone()

    if not user:
        con.close()
        return jsonify({"ok": False, "error": "User not found. Start the Telegram bot first."}), 404

    activation = con.execute(
        "SELECT status, fee, created FROM activations WHERE tg_id=?", (uid,)
    ).fetchone()
    pending_withdraw = con.execute(
        "SELECT id, amount, status, created FROM withdrawals "
        "WHERE tg_id=? AND status='pending' ORDER BY id DESC LIMIT 1",
        (uid,)
    ).fetchone()
    con.close()

    return jsonify({
        "ok": True,
        "user": {
            "telegram_id": user["tg_id"],
            "active": bool(user["active"]),
            "status": "Active" if user["active"] else "Inactive",
            "balance": user["balance"],
            "valid_referrals": user["referrals"],
            "required_referrals": REQUIRED_REFERRALS,
            "minimum_withdraw": MIN_WITHDRAW,
            "activation_fee": ACTIVATION_FEE,
            "referral_bonus": REFERRAL_BONUS,
            "activation": dict(activation) if activation else None,
            "pending_withdrawal": dict(pending_withdraw) if pending_withdraw else None
        }
    })


@app.get("/api/transactions")
def api_transactions():
    identity, error = require_user()
    if error:
        return error

    con = connect()
    rows = con.execute(
        "SELECT id, amount, reason, ref_id, created FROM ledger "
        "WHERE tg_id=? ORDER BY id DESC LIMIT 100",
        (identity["id"],)
    ).fetchall()
    con.close()

    return jsonify({
        "ok": True,
        "transactions": [dict(row) for row in rows]
    })


@app.get("/api/referrals")
def api_referrals():
    identity, error = require_user()
    if error:
        return error

    uid = identity["id"]
    con = connect()
    rows = con.execute(
        "SELECT tg_id, active FROM users WHERE referrer=? ORDER BY tg_id DESC LIMIT 100",
        (uid,)
    ).fetchall()
    con.close()

    return jsonify({
        "ok": True,
        "valid_referrals": sum(1 for row in rows if row["active"]),
        "referrals": [
            {"telegram_id": row["tg_id"], "active": bool(row["active"])}
            for row in rows
        ]
    })


@app.post("/api/activate")
def api_activate():
    identity, error = require_user()
    if error:
        return error

    body = request.get_json(silent=True) or {}
    trxid = str(body.get("trxid", "")).strip()
    if not 5 <= len(trxid) <= 100:
        return jsonify({"ok": False, "error": "সঠিক TrxID দিন।"}), 400

    uid = identity["id"]
    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        user = con.execute(
            "SELECT active FROM users WHERE tg_id=?", (uid,)
        ).fetchone()
        if not user:
            con.rollback()
            return jsonify({"ok": False, "error": "আগে Telegram bot-এ /start দিন।"}), 404
        if user["active"]:
            con.rollback()
            return jsonify({"ok": False, "error": "আপনার অ্যাকাউন্ট Active।"}), 409

        duplicate = con.execute(
            "SELECT tg_id FROM activations WHERE trxid=?", (trxid,)
        ).fetchone()
        if duplicate:
            con.rollback()
            return jsonify({"ok": False, "error": "এই TrxID ইতিমধ্যে ব্যবহার হয়েছে।"}), 409

        pending = con.execute(
            "SELECT tg_id FROM activations WHERE tg_id=? AND status='pending'",
            (uid,)
        ).fetchone()
        if pending:
            con.rollback()
            return jsonify({"ok": False, "error": "আপনার Activation আবেদন Pending আছে।"}), 409

        con.execute(
            "INSERT INTO activations(tg_id,trxid,status,fee,created) "
            "VALUES(?,?,'pending',?,?)",
            (uid, trxid, ACTIVATION_FEE, now())
        )
        con.commit()
        return jsonify({"ok": True, "message": "Activation আবেদন জমা হয়েছে। Admin যাচাই করবেন।"})
    except sqlite3.IntegrityError:
        con.rollback()
        return jsonify({"ok": False, "error": "TrxID ইতিমধ্যে ব্যবহৃত হয়েছে।"}), 409
    finally:
        con.close()


@app.post("/api/withdraw")
def api_withdraw():
    identity, error = require_user()
    if error:
        return error

    uid = identity["id"]
    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        user = con.execute(
            "SELECT active, balance, referrals FROM users WHERE tg_id=?", (uid,)
        ).fetchone()

        if not user:
            con.rollback()
            return jsonify({"ok": False, "error": "User not found. আগে bot-এ /start দিন।"}), 404
        if not user["active"]:
            con.rollback()
            return jsonify({"ok": False, "error": "আগে অ্যাকাউন্ট Active করুন।"}), 403
        if user["referrals"] < REQUIRED_REFERRALS:
            con.rollback()
            return jsonify({"ok": False, "error": f"কমপক্ষে {REQUIRED_REFERRALS}টি Valid Referral লাগবে।"}), 403
        if user["balance"] < MIN_WITHDRAW:
            con.rollback()
            return jsonify({"ok": False, "error": f"Minimum Withdraw ৳{MIN_WITHDRAW}।"}), 400

        pending = con.execute(
            "SELECT id FROM withdrawals WHERE tg_id=? AND status='pending'",
            (uid,)
        ).fetchone()
        if pending:
            con.rollback()
            return jsonify({"ok": False, "error": "আপনার একটি Withdraw আবেদন Pending আছে।"}), 409

        if budget_used(con) + MIN_WITHDRAW > MONTHLY_BUDGET:
            con.rollback()
            return jsonify({"ok": False, "error": "Monthly budget limit পূর্ণ হয়েছে।"}), 403

        con.execute(
            "INSERT INTO withdrawals(tg_id,amount,status,created) VALUES(?,?,'pending',?)",
            (uid, MIN_WITHDRAW, now())
        )
        con.commit()
        return jsonify({"ok": True, "message": "৳1000 Withdraw আবেদন জমা হয়েছে। Admin যাচাই করবেন।"})
    except sqlite3.Error:
        con.rollback()
        return jsonify({"ok": False, "error": "Database error. আবার চেষ্টা করুন।"}), 500
    finally:
        con.close()


def require_admin():
    identity, error = require_user()
    if error:
        return None, error
    if ADMIN_ID == 0 or identity["id"] != ADMIN_ID:
        return None, (jsonify({"ok": False, "error": "Admin only"}), 403)
    return identity, None


@app.get("/api/admin/pending")
def admin_pending():
    identity, error = require_admin()
    if error:
        return error

    con = connect()
    activations = con.execute(
        "SELECT tg_id,trxid,fee,created FROM activations "
        "WHERE status='pending' ORDER BY created"
    ).fetchall()
    withdrawals = con.execute(
        "SELECT id,tg_id,amount,created FROM withdrawals "
        "WHERE status='pending' ORDER BY created"
    ).fetchall()
    con.close()

    return jsonify({
        "ok": True,
        "activations": [dict(row) for row in activations],
        "withdrawals": [dict(row) for row in withdrawals]
    })


@app.post("/api/admin/activation/approve")
def admin_approve_activation():
    identity, error = require_admin()
    if error:
        return error

    body = request.get_json(silent=True) or {}
    try:
        uid = int(body.get("telegram_id"))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Valid telegram_id দিন।"}), 400

    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute(
            "SELECT a.trxid,a.fee,u.referrer,u.active "
            "FROM activations a JOIN users u ON u.tg_id=a.tg_id "
            "WHERE a.tg_id=? AND a.status='pending'",
            (uid,)
        ).fetchone()
        if not row or row["active"]:
            con.rollback()
            return jsonify({"ok": False, "error": "Pending activation পাওয়া যায়নি।"}), 404

        con.execute("UPDATE users SET active=1 WHERE tg_id=?", (uid,))
        con.execute(
            "UPDATE activations SET status='approved' WHERE tg_id=? AND status='pending'",
            (uid,)
        )
        con.execute(
            "INSERT INTO ledger(tg_id,amount,reason,ref_id,created) VALUES(?,?,?,?,?)",
            (uid, row["fee"], "activation", "ACT-" + row["trxid"], now())
        )

        referrer = row["referrer"]
        if referrer:
            con.execute(
                "UPDATE users SET balance=balance+?, referrals=referrals+1 WHERE tg_id=?",
                (REFERRAL_BONUS, referrer)
            )
            con.execute(
                "INSERT INTO ledger(tg_id,amount,reason,ref_id,created) VALUES(?,?,?,?,?)",
                (referrer, REFERRAL_BONUS, "referral_bonus", "REF-" + row["trxid"], now())
            )

        con.commit()
        return jsonify({"ok": True, "message": "Activation approved."})
    except sqlite3.IntegrityError:
        con.rollback()
        return jsonify({"ok": False, "error": "এই approval-এর ledger entry আগে থেকেই আছে।"}), 409
    finally:
        con.close()


@app.post("/api/admin/withdraw/paid")
def admin_mark_paid():
    identity, error = require_admin()
    if error:
        return error

    body = request.get_json(silent=True) or {}
    try:
        withdrawal_id = int(body.get("withdrawal_id"))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Valid withdrawal_id দিন।"}), 400

    trx = str(body.get("payment_trxid", "")).strip()
    if not 5 <= len(trx) <= 100:
        return jsonify({"ok": False, "error": "সঠিক Payment TrxID দিন।"}), 400

    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute(
            "SELECT * FROM withdrawals WHERE id=? AND status='pending'",
            (withdrawal_id,)
        ).fetchone()
        if not row:
            con.rollback()
            return jsonify({"ok": False, "error": "এই ID-তে Pending withdrawal নেই।"}), 404

        duplicate = con.execute(
            "SELECT id FROM withdrawals WHERE paid_trx=?", (trx,)
        ).fetchone()
        if duplicate:
            con.rollback()
            return jsonify({"ok": False, "error": "Payment TrxID ইতিমধ্যে ব্যবহৃত।"}), 409

        user = con.execute(
            "SELECT balance FROM users WHERE tg_id=?", (row["tg_id"],)
        ).fetchone()
        if not user or user["balance"] < row["amount"]:
            con.rollback()
            return jsonify({"ok": False, "error": "Insufficient balance."}), 400

        con.execute(
            "UPDATE users SET balance=balance-? WHERE tg_id=?",
            (row["amount"], row["tg_id"])
        )
        con.execute(
            "UPDATE withdrawals SET status='paid',paid_trx=? WHERE id=?",
            (trx, withdrawal_id)
        )
        con.execute(
            "INSERT INTO ledger(tg_id,amount,reason,ref_id,created) VALUES(?,?,?,?,?)",
            (row["tg_id"], -row["amount"], "withdrawal", "PAY-" + trx, now())
        )
        con.commit()
        return jsonify({"ok": True, "message": "Withdrawal marked paid."})
    except sqlite3.IntegrityError:
        con.rollback()
        return jsonify({"ok": False, "error": "Payment TrxID duplicate."}), 409
    finally:
        con.close()


if __name__ == "__main__":
    if not BOT_TOKEN or ADMIN_ID == 0:
        raise SystemExit("BOT_TOKEN and ADMIN_ID environment variables must be set.")
    # Local testing only. Production must use HTTPS and a production WSGI server.
    app.run(host="127.0.0.1", port=5000, debug=False)
