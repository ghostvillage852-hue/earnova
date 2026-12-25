import os
import sqlite3
import calendar
from datetime import datetime
from telegram import Update
from telegram.ext import (
    Application, CommandHandler, MessageHandler,
    ContextTypes, filters
)

# ========== CONFIGURATION ==========

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))

MONTHLY_BUDGET = 1_000_000
ACTIVATION_FEE = 50
REFERRAL_BONUS = 100
MIN_WITHDRAW = 1000
REQUIRED_REFERRALS = 10

DB = "referral.db"


# ========== DATABASE ==========

def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def setup():
    con = connect()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        tg_id INTEGER PRIMARY KEY,
        referrer INTEGER,
        active INTEGER DEFAULT 0,
        balance INTEGER DEFAULT 0,
        referrals INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS activations(
        tg_id INTEGER PRIMARY KEY,
        trxid TEXT UNIQUE,
        status TEXT DEFAULT 'pending',
        fee INTEGER DEFAULT 50,
        created TEXT
    );

    CREATE TABLE IF NOT EXISTS withdrawals(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tg_id INTEGER,
        amount INTEGER,
        status TEXT DEFAULT 'pending',
        created TEXT,
        paid_trx TEXT UNIQUE
    );

    CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY,
        value TEXT
    );

    CREATE TABLE IF NOT EXISTS ledger(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tg_id INTEGER,
        amount INTEGER,
        reason TEXT,
        ref_id TEXT UNIQUE,
        created TEXT
    );
    """)
    con.commit()
    con.close()


def now():
    return datetime.now().isoformat(timespec="seconds")


def month():
    return datetime.now().strftime("%Y-%m")


def is_admin(uid):
    return uid == ADMIN_ID and ADMIN_ID != 0


# ========== START ==========

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    referrer = None

    if context.args:
        try:
            candidate = int(context.args[0])
            if candidate != uid:
                referrer = candidate
        except ValueError:
            pass

    con = connect()
    old = con.execute(
        "SELECT tg_id FROM users WHERE tg_id=?", (uid,)
    ).fetchone()

    if not old:
        if referrer:
            exists = con.execute(
                "SELECT tg_id FROM users WHERE tg_id=?",
                (referrer,)
            ).fetchone()
            if not exists:
                referrer = None

        con.execute(
            "INSERT INTO users(tg_id,referrer) VALUES(?,?)",
            (uid, referrer)
        )
        con.commit()

    con.close()

    await update.message.reply_text(
        "স্বাগতম! ⭐ Referral Beta\n\n"
        "অ্যাকাউন্ট অ্যাক্টিভ করতে:\n"
        "/activate TRXID\n\n"
        "অন্যান্য কমান্ড:\n"
        "/balance - ব্যালেন্স\n"
        "/withdraw - Withdraw আবেদন\n"
        "/myref - Referral Link\n\n"
        "সকল পেমেন্ট Admin যাচাই করবেন।"
    )


# ========== ACTIVATION ==========

async def activate(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id

    if not context.args:
        await update.message.reply_text(
            "ব্যবহার:\n/activate YOUR_TRXID\n\n"
            "bKash/Nagad পেমেন্টের TrxID দিন।"
        )
        return

    trxid = context.args[0].strip()

    if len(trxid) < 5 or len(trxid) > 100:
        await update.message.reply_text("সঠিক TrxID দিন।")
        return

    con = connect()

    user = con.execute(
        "SELECT active FROM users WHERE tg_id=?", (uid,)
    ).fetchone()

    if not user:
        con.close()
        await update.message.reply_text("আগে /start দিন।")
        return

    if user["active"]:
        con.close()
        await update.message.reply_text("আপনার অ্যাকাউন্ট Active।")
        return

    existing = con.execute(
        "SELECT tg_id FROM activations WHERE trxid=?",
        (trxid,)
    ).fetchone()

    if existing:
        con.close()
        await update.message.reply_text(
            "এই TrxID ইতিমধ্যে ব্যবহার করা হয়েছে!"
        )
        return

    pending = con.execute(
        "SELECT tg_id FROM activations WHERE tg_id=? AND status='pending'",
        (uid,)
    ).fetchone()

    if pending:
        con.close()
        await update.message.reply_text(
            "আপনার একটি Activation আবেদন Pending আছে।"
        )
        return

    con.execute(
        """INSERT INTO activations(tg_id,trxid,status,fee,created)
        VALUES(?,?,'pending',?,?)""",
        (uid, trxid, ACTIVATION_FEE, now())
    )
    con.commit()
    con.close()

    await update.message.reply_text(
        "আপনার Activation আবেদন জমা হয়েছে।\n"
        "Admin যাচাই করার পর Active হবে।"
    )

    await context.bot.send_message(
        ADMIN_ID,
        f"নতুন Activation আবেদন\n"
        f"User: {uid}\n"
        f"TrxID: {trxid}\n"
        f"Approve: /approve {uid}"
    )


# ========== APPROVE ==========

async def approve(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return

    if not context.args:
        await update.message.reply_text("ব্যবহার: /approve TG_ID")
        return

    try:
        uid = int(context.args[0])
    except ValueError:
        return

    con = connect()

    row = con.execute("""
        SELECT a.trxid,a.fee,u.referrer,u.active
        FROM activations a
        JOIN users u ON u.tg_id=a.tg_id
        WHERE a.tg_id=? AND a.status='pending'
    """, (uid,)).fetchone()

    if not row or row["active"]:
        con.close()
        await update.message.reply_text(
            "Pending activation পাওয়া যায়নি।"
        )
        return

    # Recheck transaction uniqueness
    duplicate = con.execute("""
        SELECT tg_id FROM activations
        WHERE trxid=? AND status='approved'
    """, (row["trxid"],)).fetchone()

    if duplicate:
        con.close()
        await update.message.reply_text("Duplicate TrxID!")
        return

    con.execute(
        "UPDATE users SET active=1 WHERE tg_id=?", (uid,)
    )
    con.execute(
        "UPDATE activations SET status='approved' WHERE tg_id=?",
        (uid,)
    )

    # Activation revenue ledger
    con.execute("""
        INSERT INTO ledger(tg_id,amount,reason,ref_id,created)
        VALUES(?,?,?,?,?)
    """, (uid, row["fee"], "activation", "ACT-" + row["trxid"], now()))

    referrer = row["referrer"]

    if referrer:
        # Credit only once
        con.execute("""
            UPDATE users
            SET balance=balance+?, referrals=referrals+1
            WHERE tg_id=?
        """, (REFERRAL_BONUS, referrer))

        con.execute("""
            INSERT INTO ledger(tg_id,amount,reason,ref_id,created)
            VALUES(?,?,?,?,?)
        """, (
            referrer, REFERRAL_BONUS,
            "referral_bonus", "REF-" + row["trxid"], now()
        ))

    con.commit()
    con.close()

    await update.message.reply_text("Activation Approved!")

    try:
        await context.bot.send_message(
            uid, "আপনার অ্যাকাউন্ট Active হয়েছে! 🎉"
        )
        if referrer:
            await context.bot.send_message(
                referrer,
                "আপনার একটি Valid Referral হয়েছে!\n"
                "+৳100 Balance যোগ হয়েছে।"
            )
    except Exception:
        pass


# ========== BALANCE ==========

async def balance(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    con = connect()

    user = con.execute(
        "SELECT * FROM users WHERE tg_id=?", (uid,)
    ).fetchone()

    con.close()

    if not user:
        await update.message.reply_text("আগে /start দিন।")
        return

    await update.message.reply_text(
        f"Account: {'Active' if user['active'] else 'Inactive'}\n"
        f"Balance: ৳{user['balance']}\n"
        f"Valid Referrals: {user['referrals']}\n"
        f"Withdrawal Requirement: {REQUIRED_REFERRALS}"
    )


# ========== REFERRAL LINK ==========

async def myref(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    bot = await context.bot.get_me()

    await update.message.reply_text(
        f"আপনার Referral Link:\n"
        f"https://t.me/{bot.username}?start={uid}"
    )


# ========== BUDGET CONTROL ==========

def budget_used(con):
    start = month() + "-01"

    paid = con.execute("""
        SELECT COALESCE(SUM(amount),0)
        FROM withdrawals
        WHERE status='paid' AND created>=?
    """, (start,)).fetchone()[0]

    pending = con.execute("""
        SELECT COALESCE(SUM(amount),0)
        FROM withdrawals
        WHERE status='pending' AND created>=?
    """, (start,)).fetchone()[0]

    revenue = con.execute("""
        SELECT COALESCE(SUM(amount),0)
        FROM ledger
        WHERE reason='activation' AND created>=?
    """, (start,)).fetchone()[0]

    return max(0, paid + pending - revenue)


# ========== WITHDRAW ==========

async def withdraw(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    con = connect()

    user = con.execute(
        "SELECT * FROM users WHERE tg_id=?", (uid,)
    ).fetchone()

    if not user or not user["active"]:
        con.close()
        await update.message.reply_text("আগে অ্যাকাউন্ট Active করুন।")
        return

    if user["referrals"] < REQUIRED_REFERRALS:
        con.close()
        await update.message.reply_text(
            f"Withdraw করতে অন্তত {REQUIRED_REFERRALS}টি Valid Referral লাগবে।"
        )
        return

    if user["balance"] < MIN_WITHDRAW:
        con.close()
        await update.message.reply_text(
            f"Minimum Withdraw ৳{MIN_WITHDRAW}।"
        )
        return

    pending = con.execute("""
        SELECT id FROM withdrawals
        WHERE tg_id=? AND status='pending'
    """, (uid,)).fetchone()

    if pending:
        con.close()
        await update.message.reply_text(
            "আপনার একটি Withdraw আবেদন Pending আছে।"
        )
        return

    # Reserve the full requested payout for budget checking
    projected = budget_used(con) + MIN_WITHDRAW

    if projected > MONTHLY_BUDGET:
        con.close()
        await update.message.reply_text(
            "Budget Limit পূর্ণ হয়েছে।\n"
            "আপনার আবেদন বর্তমানে Hold থাকবে।"
        )
        return

    con.execute("""
        INSERT INTO withdrawals(tg_id,amount,status,created)
        VALUES(?,?,'pending',?)
    """, (uid, MIN_WITHDRAW, now()))

    con.commit()
    con.close()

    await update.message.reply_text(
        "Withdraw আবেদন জমা হয়েছে।\n"
        "Amount: ৳1000\n"
        "Admin যাচাই করে পেমেন্ট করবেন।"
    )

    await context.bot.send_message(
        ADMIN_ID,
        f"New Withdrawal\n"
        f"User: {uid}\n"
        f"Amount: ৳1000\n"
        f"Payment করার পর:\n/paid {uid} PAYMENT_TRXID"
    )


# ========== MARK PAID ==========

async def paid(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return

    if len(context.args) != 2:
        await update.message.reply_text(
            "ব্যবহার: /paid TG_ID PAYMENT_TRXID"
        )
        return

    try:
        uid = int(context.args[0])
        trx = context.args[1].strip()
    except ValueError:
        return

    con = connect()

    row = con.execute("""
        SELECT * FROM withdrawals
        WHERE tg_id=? AND status='pending'
    """, (uid,)).fetchone()

    if not row:
        con.close()
        await update.message.reply_text("Pending Withdraw নেই।")
        return

    duplicate = con.execute(
        "SELECT id FROM withdrawals WHERE paid_trx=?", (trx,)
    ).fetchone()

    if duplicate:
        con.close()
        await update.message.reply_text("Payment TrxID ইতিমধ্যে ব্যবহৃত!")
        return

    if budget_used(con) > MONTHLY_BUDGET:
        con.close()
        await update.message.reply_text("Budget exceeded. Payment blocked.")
        return

    user = con.execute(
        "SELECT balance FROM users WHERE tg_id=?", (uid,)
    ).fetchone()

    if not user or user["balance"] < row["amount"]:
        con.close()
        await update.message.reply_text("Insufficient balance!")
        return

    con.execute(
        "UPDATE users SET balance=balance-? WHERE tg_id=?",
        (row["amount"], uid)
    )

    con.execute("""
        UPDATE withdrawals
        SET status='paid',paid_trx=?
        WHERE id=?
    """, (trx, row["id"]))

    con.execute("""
        INSERT INTO ledger(tg_id,amount,reason,ref_id,created)
        VALUES(?,?,?,?,?)
    """, (
        uid, -row["amount"], "withdrawal",
        "PAY-" + trx, now()
    ))

    con.commit()
    con.close()

    await update.message.reply_text("Payment marked as PAID.")

    try:
        await context.bot.send_message(
            uid, f"আপনার ৳{row['amount']} Withdraw Paid হয়েছে।"
        )
    except Exception:
        pass


# ========== ADMIN STATS ==========

async def admin_stats(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return

    con = connect()
    start = month() + "-01"

    active = con.execute(
        "SELECT COUNT(*) FROM users WHERE active=1"
    ).fetchone()[0]

    total_refs = con.execute(
        "SELECT COALESCE(SUM(referrals),0) FROM users"
    ).fetchone()[0]

    activation_income = con.execute("""
        SELECT COALESCE(SUM(fee),0)
        FROM activations
        WHERE status='approved' AND created>=?
    """, (start,)).fetchone()[0]

    referral_liability = con.execute("""
        SELECT COALESCE(SUM(amount),0)
        FROM ledger
        WHERE reason='referral_bonus' AND created>=?
    """, (start,)).fetchone()[0]

    paid = con.execute("""
        SELECT COALESCE(SUM(amount),0)
        FROM withdrawals
        WHERE status='paid' AND created>=?
    """, (start,)).fetchone()[0]

    pending = con.execute("""
        SELECT COALESCE(SUM(amount),0)
        FROM withdrawals
        WHERE status='pending' AND created>=?
    """, (start,)).fetchone()[0]

    fees = 0  # Gateway fees must be entered from actual records.

    net_loss = max(0, paid - activation_income)
    remaining = max(0, MONTHLY_BUDGET - budget_used(con))

    con.close()

    await update.message.reply_text(
        "📊 MONTHLY ADMIN REPORT\n\n"
        f"Active Users: {active}\n"
        f"Valid Referrals: {total_refs}\n"
        f"Activation Income: ৳{activation_income}\n"
        f"Referral Liability: ৳{referral_liability}\n"
        f"Gateway Fees: ৳{fees}\n"
        f"Paid Withdrawals: ৳{paid}\n"
        f"Pending Withdrawals: ৳{pending}\n"
        f"Net Loss: ৳{net_loss}\n\n"
        f"Monthly Budget: ৳{MONTHLY_BUDGET}\n"
        f"Budget Remaining: ৳{remaining}"
    )


# ========== RUN BOT ==========

def main():
    if not BOT_TOKEN or ADMIN_ID == 0:
        raise ValueError("BOT_TOKEN and ADMIN_ID must be configured!")

    setup()

    app = Application.builder().token(BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("activate", activate))
    app.add_handler(CommandHandler("approve", approve))
    app.add_handler(CommandHandler("balance", balance))
    app.add_handler(CommandHandler("myref", myref))
    app.add_handler(CommandHandler("withdraw", withdraw))
    app.add_handler(CommandHandler("paid", paid))
    app.add_handler(CommandHandler("admin_stats", admin_stats))

    print("Referral Bot Started!")
    app.run_polling()


if __name__ == "__main__":
    import asyncio
    asyncio.set_event_loop(asyncio.new_event_loop())
    main()
