"""Accounts, sessions, guest identity and contact messages.

Who may see a sample is decided by its ``owner`` column:

* ``u:<user_id>``  - uploaded while signed in; only that account sees it.
* ``g:<guest_id>`` - uploaded without signing in; only the browser holding
  that guest cookie sees it. Signing in or creating an account moves these
  samples into the account, so nothing is lost.
* ``NULL``         - rows created before accounts existed. They stay reachable
  by direct link but are not listed for anyone.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from .db import get_connection

SESSION_COOKIE = "apkris_session"
GUEST_COOKIE = "apkris_guest"
SESSION_DAYS = 30
PBKDF2_ROUNDS = 240_000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Owners the current request may read, e.g. ("u:12", "g:ab12…").
current_owners: ContextVar[tuple[str, ...]] = ContextVar("current_owners", default=())
# Owner new uploads are saved under.
current_upload_owner: ContextVar[str | None] = ContextVar("current_upload_owner", default=None)


# ── schema ────────────────────────────────────────────────────────────────
def init_auth_tables() -> None:
    conn = get_connection()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS contact_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            topic TEXT NOT NULL,
            message TEXT NOT NULL,
            user_id INTEGER,
            created_at TEXT NOT NULL
        );
        """
    )
    cols = {row[1] for row in cur.execute("PRAGMA table_info(samples)")}
    if "owner" not in cols:
        cur.execute("ALTER TABLE samples ADD COLUMN owner TEXT")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_samples_owner ON samples(owner)")
    conn.commit()
    conn.close()


# ── helpers ───────────────────────────────────────────────────────────────
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except ValueError:
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return proto.split(",")[0].strip() == "https"


def _set_cookie(response: Response, request: Request, key: str, value: str, days: int) -> None:
    response.set_cookie(
        key,
        value,
        max_age=days * 86400,
        httponly=True,
        samesite="lax",
        secure=_is_https(request),
        path="/",
    )


def user_for_request(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    conn = get_connection()
    row = conn.execute(
        """
        SELECT u.id, u.email, u.name, s.expires_at
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (_token_hash(token),),
    ).fetchone()
    conn.close()
    if not row or row[3] < _now().isoformat():
        return None
    return {"id": row[0], "email": row[1], "name": row[2]}


def _public_user(user) -> dict:
    return {"id": user["id"], "email": user["email"], "name": user["name"]}


async def bind_identity(request: Request, response: Response) -> None:
    """Global dependency: work out who is asking and remember it for this request."""
    guest = request.cookies.get(GUEST_COOKIE)
    if not guest or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", guest):
        guest = secrets.token_urlsafe(24)
        _set_cookie(response, request, GUEST_COOKIE, guest, 365)
    request.state.guest_id = guest

    user = user_for_request(request)
    request.state.user = user
    owners = [f"g:{guest}"]
    if user:
        owners.insert(0, f"u:{user['id']}")
    current_owners.set(tuple(owners))
    current_upload_owner.set(owners[0])


def can_access(owner: str | None) -> bool:
    return owner is None or owner in current_owners.get()


def _start_session(request: Request, response: Response, user_id: int) -> None:
    token = secrets.token_urlsafe(32)
    conn = get_connection()
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (_now().isoformat(),))
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (_token_hash(token), user_id, (_now() + timedelta(days=SESSION_DAYS)).isoformat()),
    )
    # Keep what this browser analyzed before signing in.
    conn.execute(
        "UPDATE samples SET owner = ? WHERE owner = ?",
        (f"u:{user_id}", f"g:{request.state.guest_id}"),
    )
    conn.commit()
    conn.close()
    _set_cookie(response, request, SESSION_COOKIE, token, SESSION_DAYS)


# ── routes ────────────────────────────────────────────────────────────────
router = APIRouter(prefix="/v1")


class SignupBody(BaseModel):
    name: str
    email: str
    password: str


class LoginBody(BaseModel):
    email: str
    password: str


class ContactBody(BaseModel):
    name: str
    email: str
    topic: str = "其他"
    message: str


@router.get("/auth/me")
def me(request: Request):
    user = request.state.user
    return {"user": _public_user(user) if user else None}


@router.post("/auth/signup")
def signup(body: SignupBody, request: Request, response: Response):
    name = body.name.strip()
    email = body.email.strip().lower()
    if not name or len(name) > 40:
        raise HTTPException(400, "請輸入 1–40 字的名稱")
    if not EMAIL_RE.match(email) or len(email) > 120:
        raise HTTPException(400, "Email 格式不正確")
    if len(body.password) < 8 or len(body.password) > 128:
        raise HTTPException(400, "密碼至少需要 8 個字元")

    conn = get_connection()
    if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
        conn.close()
        raise HTTPException(409, "這個 Email 已經註冊過，請直接登入")
    cur = conn.execute(
        "INSERT INTO users (email, name, password_hash, created_at) VALUES (?, ?, ?, ?)",
        (email, name, _hash_password(body.password), _now().isoformat()),
    )
    user_id = cur.lastrowid
    conn.commit()
    conn.close()

    _start_session(request, response, user_id)
    return {"user": {"id": user_id, "email": email, "name": name}}


@router.post("/auth/login")
def login(body: LoginBody, request: Request, response: Response):
    email = body.email.strip().lower()
    conn = get_connection()
    row = conn.execute(
        "SELECT id, email, name, password_hash FROM users WHERE email = ?", (email,)
    ).fetchone()
    conn.close()
    if not row or not _verify_password(body.password, row[3]):
        raise HTTPException(401, "Email 或密碼不正確")

    _start_session(request, response, row[0])
    return {"user": {"id": row[0], "email": row[1], "name": row[2]}}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        conn = get_connection()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
        conn.commit()
        conn.close()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.post("/contact")
def contact(body: ContactBody, request: Request):
    name, email = body.name.strip(), body.email.strip()
    topic, message = body.topic.strip()[:40] or "其他", body.message.strip()
    if not name or len(name) > 60:
        raise HTTPException(400, "請輸入姓名")
    if not EMAIL_RE.match(email) or len(email) > 120:
        raise HTTPException(400, "Email 格式不正確")
    if len(message) < 5 or len(message) > 3000:
        raise HTTPException(400, "訊息需介於 5 到 3000 字")

    user = request.state.user
    conn = get_connection()
    conn.execute(
        "INSERT INTO contact_messages (name, email, topic, message, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (name, email, topic, message, user["id"] if user else None, _now().isoformat()),
    )
    conn.commit()
    conn.close()
    return {"ok": True}
