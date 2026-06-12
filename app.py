"""Крипто-трекер: Flask-сервер с авторизацией и прокси к CoinGecko API."""

import os
import sqlite3
import time
from datetime import timedelta
from pathlib import Path

import requests
from flask import Flask, g, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "users.db"

COINGECKO_URL = (
    "https://api.coingecko.com/api/v3/coins/markets"
    "?vs_currency=usd&order=market_cap_desc&per_page=10&page=1"
    "&sparkline=true&price_change_percentage=24h"
)
CACHE_TTL = 30  # секунд

app = Flask(__name__)
# В продакшене задайте SECRET_KEY в переменных окружения,
# иначе сессии будут сбрасываться при каждом перезапуске
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)
app.permanent_session_lifetime = timedelta(days=30)

# ─── База данных ───────────────────────────────────────────────


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )


# ─── Кеш данных CoinGecko ──────────────────────────────────────

_cache = {"data": None, "fetched_at": 0.0}


def fetch_coins():
    now = time.monotonic()
    if _cache["data"] is not None and now - _cache["fetched_at"] < CACHE_TTL:
        return _cache["data"]

    response = requests.get(COINGECKO_URL, timeout=10)
    response.raise_for_status()
    _cache["data"] = response.json()
    _cache["fetched_at"] = now
    return _cache["data"]


# ─── Страница ──────────────────────────────────────────────────


@app.get("/")
def index():
    return render_template("index.html")


# ─── API: курсы криптовалют ────────────────────────────────────


@app.get("/api/crypto")
def api_crypto():
    try:
        return jsonify(fetch_coins())
    except requests.RequestException:
        # Если CoinGecko недоступен, отдаём устаревший кеш, когда он есть
        if _cache["data"] is not None:
            return jsonify(_cache["data"])
        return jsonify({"error": "Не удалось получить данные CoinGecko"}), 502


# ─── API: авторизация ──────────────────────────────────────────


def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return get_db().execute(
        "SELECT id, name, email FROM users WHERE id = ?", (user_id,)
    ).fetchone()


@app.get("/api/me")
def api_me():
    user = current_user()
    if user is None:
        return jsonify({"user": None})
    return jsonify({"user": {"name": user["name"], "email": user["email"]}})


@app.post("/api/register")
def api_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if len(name) < 2:
        return jsonify({"error": "Имя должно содержать минимум 2 символа"}), 400
    if "@" not in email or "." not in email:
        return jsonify({"error": "Некорректный email"}), 400
    if len(password) < 6:
        return jsonify({"error": "Пароль должен содержать минимум 6 символов"}), 400

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
            (name, email, generate_password_hash(password)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Пользователь с таким email уже существует"}), 409

    session.permanent = True
    session["user_id"] = cursor.lastrowid
    return jsonify({"user": {"name": name, "email": email}}), 201


@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    remember = bool(data.get("remember"))

    user = get_db().execute(
        "SELECT * FROM users WHERE email = ?", (email,)
    ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Неверный email или пароль"}), 401

    session.permanent = remember
    session["user_id"] = user["id"]
    return jsonify({"user": {"name": user["name"], "email": user["email"]}})


@app.post("/api/logout")
def api_logout():
    session.clear()
    return jsonify({"ok": True})


# ─── Запуск ────────────────────────────────────────────────────

init_db()

if __name__ == "__main__":
    app.run(debug=True, port=5000)
