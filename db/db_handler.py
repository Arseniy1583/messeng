"""Локальные учётные записи. Пароли никогда не сохраняются в открытом виде."""
import hashlib
import hmac
import secrets
import sqlite3
from pathlib import Path

ITERATIONS = 310_000


class DBHandler:
    def __init__(self, db_path=None):
        self.path = Path(db_path or Path.home() / '.mesenj' / 'users.sqlite3')  # файл с БД
        self.path.parent.mkdir(parents=True, exist_ok=True)  # будет располагаться в C:/Users/User/.mesenj
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL, iterations INTEGER NOT NULL)')  # создать табличку с нужными полями

    def register_user(self, username, password):
        username = username.strip()
        if not username or len(username) > 64:
            raise ValueError('Имя пользователя должно содержать от 1 до 64 символов.')
        if not password or len(password) > 1024:
            raise ValueError('Пароль должен содержать от 1 до 1024 символов.')
        salt = secrets.token_bytes(16)  # сгенерировать соль для sha256
        digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS)  # закодировать пароль в sha256
        try:
            with sqlite3.connect(self.path) as db:
                db.execute('INSERT INTO users VALUES (?, ?, ?, ?)', (username, salt, digest, ITERATIONS))  # вставить всё в бд
        except sqlite3.IntegrityError as exc:
            raise ValueError('Пользователь с таким именем уже существует.') from exc
        return username

    def check_user(self, username, password):
        with sqlite3.connect(self.path) as db:
            row = db.execute('SELECT salt, password_hash, iterations FROM users WHERE username = ?', (username.strip(),)).fetchone()
        if not row or not isinstance(password, str):
            return False
        salt, expected, iterations = row
        actual = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)  # закодировать введённый пароль в sha256
        return hmac.compare_digest(actual, expected)  # сравнить введённый пароль с паролем из базы
