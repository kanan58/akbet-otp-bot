"""Telegram OTP service.

Flow:
1. User opens the bot once and shares their phone number (links phone <-> Telegram).
2. Website backend calls POST /otp/send  -> bot sends a 6-digit code in Telegram.
3. Website backend calls POST /otp/verify -> checks the code the user typed.
Purpose is "register" (verify phone at sign-up) or "recover" (forgot account).
"""
import hashlib
import hmac
import logging
import os
import secrets
from contextlib import asynccontextmanager
from typing import Literal

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel
from telegram import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
    Update,
)
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

logging.basicConfig(level=logging.INFO)

BOT_TOKEN = os.environ["BOT_TOKEN"].strip()
DATABASE_URL = os.environ["DATABASE_URL"]
API_KEY = os.environ["API_KEY"]
OTP_SECRET = os.environ["OTP_SECRET"].encode()
WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]
BOT_USERNAME = os.environ.get("BOT_USERNAME", "")
BASE_URL = os.environ.get("RENDER_EXTERNAL_URL", "")
DEFAULT_CC = os.environ.get("DEFAULT_COUNTRY_CODE", "251")

OTP_TTL_MIN = 5
MAX_ATTEMPTS = 5
MAX_SENDS_PER_10_MIN = 3


# ---------- helpers ----------
def norm_phone(p: str) -> str:
    """Digits only, international format without '+', e.g. 251911223344.
    Local numbers like 0911223344 or 911223344 get the default country code."""
    d = "".join(ch for ch in p if ch.isdigit())
    if d.startswith("00"):
        d = d[2:]
    elif d.startswith("0"):
        d = DEFAULT_CC + d[1:]
    elif len(d) == 9:
        d = DEFAULT_CC + d
    return d


def hash_code(phone: str, purpose: str, code: str) -> str:
    return hmac.new(OTP_SECRET, f"{phone}:{purpose}:{code}".encode(), hashlib.sha256).hexdigest()


async def db_fetchone(sql, params=()):
    async with await psycopg.AsyncConnection.connect(DATABASE_URL) as conn:
        cur = await conn.execute(sql, params)
        return await cur.fetchone()


async def db_exec(sql, params=()):
    async with await psycopg.AsyncConnection.connect(DATABASE_URL) as conn:
        await conn.execute(sql, params)
        await conn.commit()


# ---------- Telegram bot ----------
tg = Application.builder().token(BOT_TOKEN).updater(None).build()

SHARE_HELP = (
    "Welcome to AKbet OTP! Tap the button below to share your phone number. "
    "Your website verification and account recovery codes will be sent here.\n\n"
    "(Use the button - typing the number does not work.)"
)


async def ask_for_phone(update: Update):
    button = KeyboardButton("\U0001F4F1 Share my phone number", request_contact=True)
    await update.message.reply_text(
        SHARE_HELP,
        reply_markup=ReplyKeyboardMarkup([[button]], resize_keyboard=True, one_time_keyboard=True),
    )


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    row = await db_fetchone("select phone from bot_users where telegram_id=%s", (update.effective_user.id,))
    if row:
        await update.message.reply_text(
            "✅ Your phone is linked. Verification and recovery codes will arrive here.\n"
            "/me - see linked phone\n/forget - unlink and delete my data"
        )
        return
    await ask_for_phone(update)


async def contact(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    c = update.message.contact
    if c.user_id != user.id:
        await update.message.reply_text("Please share your own phone number using the button.")
        return
    phone = norm_phone(c.phone_number)
    try:
        await db_exec(
            """insert into bot_users (telegram_id, first_name, username, phone)
               values (%s,%s,%s,%s)
               on conflict (telegram_id) do update
               set first_name=excluded.first_name, username=excluded.username, phone=excluded.phone""",
            (user.id, user.first_name, user.username, phone),
        )
    except psycopg.errors.UniqueViolation:
        await update.message.reply_text("This phone number is already linked to another Telegram account.")
        return
    await update.message.reply_text(
        "✅ Phone linked. Go back to the website and request your code.",
        reply_markup=ReplyKeyboardRemove(),
    )


async def me(update: Update, context: ContextTypes.DEFAULT_TYPE):
    row = await db_fetchone("select phone from bot_users where telegram_id=%s", (update.effective_user.id,))
    if not row:
        await update.message.reply_text("No phone linked. Send /start.")
        return
    await update.message.reply_text(f"Linked phone: +{row[0]}")


async def forget(update: Update, context: ContextTypes.DEFAULT_TYPE):
    kb = InlineKeyboardMarkup(
        [[
            InlineKeyboardButton("Yes, delete", callback_data="forget_yes"),
            InlineKeyboardButton("Cancel", callback_data="forget_no"),
        ]]
    )
    await update.message.reply_text("Unlink your phone and delete your data from this bot?", reply_markup=kb)


async def forget_choice(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    if q.data == "forget_yes":
        row = await db_fetchone("select phone from bot_users where telegram_id=%s", (q.from_user.id,))
        if row:
            await db_exec("delete from otp_codes where phone=%s", (row[0],))
        await db_exec("delete from bot_users where telegram_id=%s", (q.from_user.id,))
        await q.edit_message_text("\U0001F5D1 Deleted. Send /start to link again.")
    else:
        await q.edit_message_text("Cancelled.")


async def other_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    row = await db_fetchone("select 1 from bot_users where telegram_id=%s", (update.effective_user.id,))
    if row:
        await update.message.reply_text("Your phone is linked. Codes will arrive here.\n/me - see linked phone\n/forget - unlink")
    else:
        await ask_for_phone(update)


tg.add_handler(CommandHandler("start", start))
tg.add_handler(CommandHandler("me", me))
tg.add_handler(CommandHandler("forget", forget))
tg.add_handler(CallbackQueryHandler(forget_choice, pattern="^forget_"))
tg.add_handler(MessageHandler(filters.CONTACT, contact))
tg.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, other_text))


# ---------- API for the website backend ----------
@asynccontextmanager
async def lifespan(_: FastAPI):
    await tg.initialize()
    await tg.start()
    if BASE_URL:
        await tg.bot.set_webhook(
            f"{BASE_URL}/webhook",
            secret_token=WEBHOOK_SECRET,
            allowed_updates=["message", "callback_query"],
        )
    yield
    await tg.stop()
    await tg.shutdown()


api = FastAPI(lifespan=lifespan)


def check_key(key: str | None):
    if not key or not hmac.compare_digest(key, API_KEY):
        raise HTTPException(401, "invalid_api_key")


class SendIn(BaseModel):
    phone: str
    purpose: Literal["register", "recover"]


class VerifyIn(BaseModel):
    phone: str
    purpose: Literal["register", "recover"]
    code: str


@api.get("/")
async def health():
    return {"ok": True}


@api.post("/webhook")
async def webhook(request: Request, x_telegram_bot_api_secret_token: str | None = Header(None)):
    if not x_telegram_bot_api_secret_token or not hmac.compare_digest(
        x_telegram_bot_api_secret_token, WEBHOOK_SECRET
    ):
        raise HTTPException(403)
    update = Update.de_json(await request.json(), tg.bot)
    await tg.process_update(update)
    return {"ok": True}


@api.post("/otp/send")
async def otp_send(body: SendIn, x_api_key: str | None = Header(None)):
    check_key(x_api_key)
    phone = norm_phone(body.phone)
    if len(phone) < 8:
        raise HTTPException(400, "invalid_phone")

    link = await db_fetchone("select telegram_id from bot_users where phone=%s", (phone,))
    if not link:
        return {"status": "not_linked", "bot_link": f"https://t.me/{BOT_USERNAME}" if BOT_USERNAME else None}

    recent = await db_fetchone(
        "select count(*) from otp_codes where phone=%s and created_at > now() - interval '10 minutes'",
        (phone,),
    )
    if recent[0] >= MAX_SENDS_PER_10_MIN:
        raise HTTPException(429, "too_many_requests")

    code = f"{secrets.randbelow(10**6):06d}"
    await db_exec(
        "update otp_codes set used=true where phone=%s and purpose=%s and used=false",
        (phone, body.purpose),
    )
    await db_exec(
        "insert into otp_codes (phone, purpose, code_hash, expires_at) "
        "values (%s,%s,%s, now() + make_interval(mins => %s))",
        (phone, body.purpose, hash_code(phone, body.purpose, code), OTP_TTL_MIN),
    )
    what = "phone verification" if body.purpose == "register" else "account recovery"
    try:
        await tg.bot.send_message(
            chat_id=link[0],
            text=f"\U0001F510 Your AKbet {what} code: {code}\nValid for {OTP_TTL_MIN} minutes. Never share it with anyone.",
        )
    except TelegramError:
        logging.exception("Telegram delivery failed")
        return {"status": "delivery_failed"}
    return {"status": "sent", "expires_in_seconds": OTP_TTL_MIN * 60}


@api.post("/otp/verify")
async def otp_verify(body: VerifyIn, x_api_key: str | None = Header(None)):
    check_key(x_api_key)
    phone = norm_phone(body.phone)
    row = await db_fetchone(
        "select id, code_hash, attempts from otp_codes "
        "where phone=%s and purpose=%s and used=false and expires_at > now() "
        "order by id desc limit 1",
        (phone, body.purpose),
    )
    if not row:
        return {"valid": False, "reason": "expired_or_missing"}
    otp_id, code_hash, attempts = row
    if attempts >= MAX_ATTEMPTS:
        await db_exec("update otp_codes set used=true where id=%s", (otp_id,))
        return {"valid": False, "reason": "too_many_attempts"}
    if hmac.compare_digest(code_hash, hash_code(phone, body.purpose, body.code.strip())):
        await db_exec("update otp_codes set used=true where id=%s", (otp_id,))
        return {"valid": True}
    await db_exec("update otp_codes set attempts=attempts+1 where id=%s", (otp_id,))
    return {"valid": False, "reason": "wrong_code"}
