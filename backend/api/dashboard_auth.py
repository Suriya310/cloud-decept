"""
Dashboard authentication (G9a).

Accounts, server-side sessions and an audit trail for the investigation
dashboard, stored in three additive PostgreSQL tables. Nothing here reads or
writes telemetry.

Trust model
-----------
* Only the dashboard server talks to these endpoints. Every call must carry
  the shared service token (env DASHBOARD_SERVICE_TOKEN) in the
  ``X-CD-Service-Token`` header. If the token is not configured, every
  endpoint fails closed with 503.
* The browser holds only an opaque random session token in an HttpOnly cookie.
  The database stores its SHA-256, never the token itself.
* Passwords are hashed with scrypt (N=2**14, r=8, p=1, 16-byte salt).
* Roles: ``viewer`` (read-only investigation, captured passwords masked) and
  ``admin`` (may also reveal captured attacker passwords; every reveal is
  audited). The role is always re-read from the database; the backend never
  trusts a role supplied by the caller.

Brute-force protection
----------------------
* Per account: after LOCKOUT_THRESHOLD consecutive failures the account is
  locked for LOCKOUT_SECONDS (persisted, survives restarts).
* Global: at most GLOBAL_LOGIN_LIMIT login attempts per GLOBAL_LOGIN_WINDOW
  seconds across all usernames (in memory). Per-IP limits are not used: every
  request reaches the dashboard through the same SSH tunnel address.
* Unknown usernames are checked against a dummy hash so response time does not
  reveal whether an account exists; the error message is identical.

Account management is CLI-only (no HTTP endpoint creates users):
    docker exec -it clouddecept-api python -m backend.api.dashboard_auth create-user --username NAME --role admin
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Deque, Dict, List, Optional

logger = logging.getLogger("backend-api.dashboard-auth")

SERVICE_TOKEN_HEADER = "X-CD-Service-Token"
ROLES = ("viewer", "admin")
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024

SESSION_IDLE_SECONDS = int(os.getenv("DASHBOARD_SESSION_IDLE_SECONDS", str(30 * 60)))
SESSION_ABSOLUTE_SECONDS = int(os.getenv("DASHBOARD_SESSION_ABSOLUTE_SECONDS", str(8 * 3600)))
LAST_SEEN_WRITE_INTERVAL = 60

LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 15 * 60
GLOBAL_LOGIN_LIMIT = 30
GLOBAL_LOGIN_WINDOW = 60

GENERIC_LOGIN_ERROR = "Invalid username or password."

DDL = [
    """
    CREATE TABLE IF NOT EXISTS dashboard_users (
        id SERIAL PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('viewer', 'admin')),
        disabled BOOLEAN NOT NULL DEFAULT FALSE,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        password_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_login_at TIMESTAMPTZ
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dashboard_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES dashboard_users(id),
        created_at TIMESTAMPTZ NOT NULL,
        last_seen_at TIMESTAMPTZ NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        revoked_at TIMESTAMPTZ,
        user_agent TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dashboard_audit (
        id BIGSERIAL PRIMARY KEY,
        at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        username TEXT,
        action TEXT NOT NULL,
        target TEXT,
        outcome TEXT NOT NULL,
        detail JSONB
    )
    """,
    "CREATE INDEX IF NOT EXISTS dashboard_audit_at_idx ON dashboard_audit (at)",
]


# ------------------------------------------------------------------
# Password hashing
# ------------------------------------------------------------------

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=SCRYPT_MAXMEM)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), maxmem=SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


# Used for unknown usernames so that a missing account costs the same time as a wrong password.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(24))


def validate_new_password(password: str) -> Optional[str]:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return "Password is too long."
    return None


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def service_token_ok(supplied: Optional[str], configured: Optional[str]) -> bool:
    """Constant-time comparison; an unconfigured token never matches (fail closed)."""
    if not configured or len(configured) < 32 or not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), configured.encode("utf-8"))


# ------------------------------------------------------------------
# Storage
# ------------------------------------------------------------------

@dataclass
class User:
    id: int
    username: str
    password_hash: str
    role: str
    disabled: bool = False
    failed_attempts: int = 0
    locked_until: Optional[datetime] = None


@dataclass
class SessionRow:
    token_hash: str
    user_id: int
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime] = None
    user_agent: str = ""


class MemoryStore:
    """In-memory store with the same interface as PostgresStore (used by unit tests)."""

    def __init__(self) -> None:
        self.users: Dict[int, User] = {}
        self.sessions: Dict[str, SessionRow] = {}
        self.audit: List[Dict[str, Any]] = []
        self._next_id = 1

    def get_user_by_name(self, username: str) -> Optional[User]:
        return next((u for u in self.users.values() if u.username == username), None)

    def get_user(self, user_id: int) -> Optional[User]:
        return self.users.get(user_id)

    def create_user(self, username: str, password_hash: str, role: str) -> User:
        if self.get_user_by_name(username):
            raise ValueError("username exists")
        u = User(self._next_id, username, password_hash, role)
        self.users[u.id] = u
        self._next_id += 1
        return u

    def update_user(self, user_id: int, **fields: Any) -> None:
        u = self.users[user_id]
        for k, v in fields.items():
            setattr(u, k, v)

    def insert_session(self, row: SessionRow) -> None:
        self.sessions[row.token_hash] = row

    def get_session(self, th: str) -> Optional[SessionRow]:
        return self.sessions.get(th)

    def touch_session(self, th: str, when: datetime) -> None:
        if th in self.sessions:
            self.sessions[th].last_seen_at = when

    def revoke_session(self, th: str, when: datetime) -> None:
        s = self.sessions.get(th)
        if s and s.revoked_at is None:
            s.revoked_at = when

    def revoke_user_sessions(self, user_id: int, when: datetime) -> None:
        for s in self.sessions.values():
            if s.user_id == user_id and s.revoked_at is None:
                s.revoked_at = when

    def add_audit(self, username: Optional[str], action: str, target: Optional[str], outcome: str,
                  detail: Optional[Dict[str, Any]] = None) -> None:
        self.audit.append({"username": username, "action": action, "target": target,
                           "outcome": outcome, "detail": detail or {}})

    def list_users(self) -> List[User]:
        return list(self.users.values())


class PostgresStore:
    """psycopg2 pool-backed store. All statements are parameterised."""

    def __init__(self, pool_getter: Callable[[], Any]) -> None:
        self._pool_getter = pool_getter

    def _run(self, sql: str, params: tuple = (), fetch: str = "none") -> Any:
        pool = self._pool_getter()
        if pool is None:
            raise RuntimeError("PostgreSQL pool not initialised")
        conn = pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                result = None
                if fetch == "one":
                    result = cur.fetchone()
                elif fetch == "all":
                    result = cur.fetchall()
            conn.commit()
            return result
        except Exception:
            conn.rollback()
            raise
        finally:
            pool.putconn(conn)

    def init_schema(self) -> None:
        for stmt in DDL:
            self._run(stmt)

    _USER_COLS = "id, username, password_hash, role, disabled, failed_attempts, locked_until"

    def get_user_by_name(self, username: str) -> Optional[User]:
        r = self._run(f"SELECT {self._USER_COLS} FROM dashboard_users WHERE username = %s", (username,), "one")
        return User(*r) if r else None

    def get_user(self, user_id: int) -> Optional[User]:
        r = self._run(f"SELECT {self._USER_COLS} FROM dashboard_users WHERE id = %s", (user_id,), "one")
        return User(*r) if r else None

    def create_user(self, username: str, password_hash: str, role: str) -> User:
        r = self._run(
            f"INSERT INTO dashboard_users (username, password_hash, role) VALUES (%s, %s, %s) RETURNING {self._USER_COLS}",
            (username, password_hash, role), "one",
        )
        return User(*r)

    _UPDATABLE = {"password_hash", "role", "disabled", "failed_attempts", "locked_until", "last_login_at",
                  "password_changed_at"}

    def update_user(self, user_id: int, **fields: Any) -> None:
        cols = [k for k in fields if k in self._UPDATABLE]
        if not cols:
            return
        sets = ", ".join(f"{c} = %s" for c in cols)
        self._run(f"UPDATE dashboard_users SET {sets} WHERE id = %s", tuple(fields[c] for c in cols) + (user_id,))

    def insert_session(self, row: SessionRow) -> None:
        self._run(
            "INSERT INTO dashboard_sessions (token_hash, user_id, created_at, last_seen_at, expires_at, user_agent) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (row.token_hash, row.user_id, row.created_at, row.last_seen_at, row.expires_at, row.user_agent[:300]),
        )

    def get_session(self, th: str) -> Optional[SessionRow]:
        r = self._run(
            "SELECT token_hash, user_id, created_at, last_seen_at, expires_at, revoked_at, coalesce(user_agent, '') "
            "FROM dashboard_sessions WHERE token_hash = %s", (th,), "one",
        )
        return SessionRow(*r) if r else None

    def touch_session(self, th: str, when: datetime) -> None:
        self._run("UPDATE dashboard_sessions SET last_seen_at = %s WHERE token_hash = %s", (when, th))

    def revoke_session(self, th: str, when: datetime) -> None:
        self._run("UPDATE dashboard_sessions SET revoked_at = %s WHERE token_hash = %s AND revoked_at IS NULL",
                  (when, th))

    def revoke_user_sessions(self, user_id: int, when: datetime) -> None:
        self._run("UPDATE dashboard_sessions SET revoked_at = %s WHERE user_id = %s AND revoked_at IS NULL",
                  (when, user_id))

    def add_audit(self, username: Optional[str], action: str, target: Optional[str], outcome: str,
                  detail: Optional[Dict[str, Any]] = None) -> None:
        self._run(
            "INSERT INTO dashboard_audit (username, action, target, outcome, detail) VALUES (%s, %s, %s, %s, %s)",
            (username, action, target, outcome, json.dumps(detail or {})),
        )

    def list_users(self) -> List[User]:
        return [User(*r) for r in self._run(f"SELECT {self._USER_COLS} FROM dashboard_users ORDER BY id", (), "all")]


# ------------------------------------------------------------------
# Service
# ------------------------------------------------------------------

class GlobalRateLimiter:
    def __init__(self, limit: int, window: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.window, self.clock = limit, window, clock
        self._hits: Deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = self.clock()
        with self._lock:
            while self._hits and now - self._hits[0] >= self.window:
                self._hits.popleft()
            if len(self._hits) >= self.limit:
                return False
            self._hits.append(now)
            return True


class AuthError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Principal:
    username: str
    role: str
    user_id: int
    session_expires_at: datetime
    idle_expires_at: datetime

    def to_dict(self) -> Dict[str, Any]:
        return {
            "username": self.username,
            "role": self.role,
            "expires_at": self.session_expires_at.isoformat(),
            "idle_expires_at": self.idle_expires_at.isoformat(),
        }


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class AuthService:
    store: Any
    clock: Callable[[], datetime] = _utcnow
    limiter: GlobalRateLimiter = field(default_factory=lambda: GlobalRateLimiter(GLOBAL_LOGIN_LIMIT, GLOBAL_LOGIN_WINDOW))
    idle_seconds: int = SESSION_IDLE_SECONDS
    absolute_seconds: int = SESSION_ABSOLUTE_SECONDS

    def login(self, username: str, password: str, user_agent: str = "") -> tuple[str, Principal]:
        username = (username or "").strip()
        if not self.limiter.allow():
            self.store.add_audit(username[:64] or None, "login", None, "rate_limited")
            raise AuthError(429, "Too many login attempts. Wait a minute and try again.")
        if not USERNAME_RE.match(username) or not password or len(password) > MAX_PASSWORD_LENGTH:
            verify_password(password or "x", _DUMMY_HASH)
            self.store.add_audit(username[:64] or None, "login", None, "failure", {"reason": "malformed"})
            raise AuthError(401, GENERIC_LOGIN_ERROR)

        now = self.clock()
        user = self.store.get_user_by_name(username)
        if user is None:
            verify_password(password, _DUMMY_HASH)
            self.store.add_audit(username, "login", None, "failure", {"reason": "unknown_user"})
            raise AuthError(401, GENERIC_LOGIN_ERROR)

        if user.locked_until is not None and user.locked_until > now:
            verify_password(password, _DUMMY_HASH)
            self.store.add_audit(username, "login", None, "locked")
            raise AuthError(423, "This account is temporarily locked after repeated failed logins. Try again later.")

        if not verify_password(password, user.password_hash) or user.disabled:
            failures = user.failed_attempts + 1
            fields: Dict[str, Any] = {"failed_attempts": failures}
            if failures >= LOCKOUT_THRESHOLD:
                fields["locked_until"] = now + timedelta(seconds=LOCKOUT_SECONDS)
                fields["failed_attempts"] = 0
            self.store.update_user(user.id, **fields)
            self.store.add_audit(username, "login", None, "failure",
                                 {"reason": "disabled" if user.disabled else "bad_password",
                                  "locked": "locked_until" in fields})
            raise AuthError(401, GENERIC_LOGIN_ERROR)

        self.store.update_user(user.id, failed_attempts=0, locked_until=None, last_login_at=now)
        token = secrets.token_urlsafe(32)
        row = SessionRow(
            token_hash=token_hash(token), user_id=user.id, created_at=now, last_seen_at=now,
            expires_at=now + timedelta(seconds=self.absolute_seconds), user_agent=(user_agent or "")[:300],
        )
        self.store.insert_session(row)
        self.store.add_audit(username, "login", None, "success")
        return token, self._principal(user, row, now)

    def _principal(self, user: User, row: SessionRow, now: datetime) -> Principal:
        idle_exp = min(row.expires_at, now + timedelta(seconds=self.idle_seconds))
        return Principal(user.username, user.role, user.id, row.expires_at, idle_exp)

    def validate(self, token: Optional[str]) -> Principal:
        if not token or len(token) > 200:
            raise AuthError(401, "Not signed in.")
        th = token_hash(token)
        row = self.store.get_session(th)
        now = self.clock()
        if row is None or row.revoked_at is not None:
            raise AuthError(401, "Not signed in.")
        if now >= row.expires_at:
            raise AuthError(401, "Your session has expired. Sign in again.")
        if (now - row.last_seen_at).total_seconds() >= self.idle_seconds:
            self.store.revoke_session(th, now)
            raise AuthError(401, "Your session expired after inactivity. Sign in again.")
        user = self.store.get_user(row.user_id)
        if user is None or user.disabled:
            self.store.revoke_session(th, now)
            raise AuthError(401, "Not signed in.")
        if (now - row.last_seen_at).total_seconds() >= LAST_SEEN_WRITE_INTERVAL:
            self.store.touch_session(th, now)
            row.last_seen_at = now
        return self._principal(user, row, now)

    def logout(self, token: Optional[str]) -> None:
        if not token:
            return
        th = token_hash(token)
        row = self.store.get_session(th)
        if row is None:
            return
        user = self.store.get_user(row.user_id)
        self.store.revoke_session(th, self.clock())
        self.store.add_audit(user.username if user else None, "logout", None, "success")

    def authorize_credential_reveal(self, token: Optional[str], session_id: str) -> Principal:
        principal = self.validate(token)
        if principal.role != "admin":
            self.store.add_audit(principal.username, "credential_reveal", session_id, "denied",
                                 {"role": principal.role})
            raise AuthError(403, "Only administrators can reveal captured passwords.")
        self.store.add_audit(principal.username, "credential_reveal", session_id, "granted")
        return principal

    # Account management (CLI only)
    def create_user(self, username: str, password: str, role: str) -> User:
        if not USERNAME_RE.match(username):
            raise ValueError("Username must be 3-64 characters: letters, digits, '.', '_' or '-'.")
        if role not in ROLES:
            raise ValueError(f"Role must be one of {ROLES}.")
        problem = validate_new_password(password)
        if problem:
            raise ValueError(problem)
        user = self.store.create_user(username, hash_password(password), role)
        self.store.add_audit(None, "user_create", username, "success", {"role": role, "via": "cli"})
        return user

    def set_password(self, username: str, password: str) -> None:
        problem = validate_new_password(password)
        if problem:
            raise ValueError(problem)
        user = self.store.get_user_by_name(username)
        if user is None:
            raise ValueError("No such user.")
        now = self.clock()
        self.store.update_user(user.id, password_hash=hash_password(password), password_changed_at=now,
                               failed_attempts=0, locked_until=None)
        self.store.revoke_user_sessions(user.id, now)
        self.store.add_audit(None, "password_set", username, "success", {"via": "cli"})

    def set_disabled(self, username: str, disabled: bool) -> None:
        user = self.store.get_user_by_name(username)
        if user is None:
            raise ValueError("No such user.")
        self.store.update_user(user.id, disabled=disabled)
        if disabled:
            self.store.revoke_user_sessions(user.id, self.clock())
        self.store.add_audit(None, "user_disable" if disabled else "user_enable", username, "success", {"via": "cli"})

    def unlock(self, username: str) -> None:
        user = self.store.get_user_by_name(username)
        if user is None:
            raise ValueError("No such user.")
        self.store.update_user(user.id, failed_attempts=0, locked_until=None)
        self.store.add_audit(None, "user_unlock", username, "success", {"via": "cli"})


# ------------------------------------------------------------------
# CLI: account management on the VM (passwords are read with getpass, never as arguments)
# ------------------------------------------------------------------

def _cli_store() -> PostgresStore:
    import psycopg2
    from psycopg2.pool import SimpleConnectionPool

    pool = SimpleConnectionPool(
        1, 2,
        host=os.getenv("POSTGRES_HOST", "postgres"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        user=os.getenv("POSTGRES_USER", "clouddecept"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
        database=os.getenv("POSTGRES_DB", "clouddecept"),
    )
    store = PostgresStore(lambda: pool)
    store.init_schema()
    return store


def _read_new_password() -> str:
    first = getpass.getpass("New password (min %d chars): " % MIN_PASSWORD_LENGTH)
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise ValueError("Passwords do not match.")
    return first


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="dashboard_auth", description="Manage CloudDecept dashboard accounts.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user")
    c.add_argument("--username", required=True)
    c.add_argument("--role", choices=ROLES, default="viewer")
    for name in ("set-password", "disable", "enable", "unlock"):
        p = sub.add_parser(name)
        p.add_argument("--username", required=True)
    sub.add_parser("list-users")
    args = parser.parse_args(argv)

    svc = AuthService(_cli_store())
    try:
        if args.cmd == "create-user":
            svc.create_user(args.username, _read_new_password(), args.role)
            print(f"Created {args.role} account '{args.username}'.")
        elif args.cmd == "set-password":
            svc.set_password(args.username, _read_new_password())
            print(f"Password changed for '{args.username}'; existing sessions were signed out.")
        elif args.cmd in ("disable", "enable"):
            svc.set_disabled(args.username, args.cmd == "disable")
            print(f"Account '{args.username}' {args.cmd}d.")
        elif args.cmd == "unlock":
            svc.unlock(args.username)
            print(f"Account '{args.username}' unlocked.")
        elif args.cmd == "list-users":
            for u in svc.store.list_users():
                state = "disabled" if u.disabled else ("locked" if u.locked_until and u.locked_until > _utcnow() else "active")
                print(f"{u.username}\t{u.role}\t{state}")
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
