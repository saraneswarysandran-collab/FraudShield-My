"""
Secure Password Reset Service for FraudShieldMY.

Uses the Oracle PASSWORD_RESET_TOKEN table with strict separation between:
  - REVOKED_AT : set when a token is superseded by a newer reset request or failed email
                 (NEVER invalidates existing authenticated sessions!)
  - USED_AT    : set ONLY inside the atomic transaction when a password reset succeeds
                 (invalidates sessions created before MAX(USED_AT)!)

All timestamps written to Oracle use UTC (SYS_EXTRACT_UTC(SYSTIMESTAMP) / naive UTC datetime)
to prevent server timezone drift between the app host and Oracle Database.
"""

import hashlib
import logging
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.auth.security import hash_password
from backend.core.db_utils import oracle_cursor
from backend.services.email_service import (
    build_reset_url,
    is_smtp_configured,
    send_password_reset_email,
)

logger = logging.getLogger("fraudshield.password_reset")

NEUTRAL_RESET_MESSAGE = (
    "If an active account matches that email address, a password reset link has been sent. "
    "Please check your inbox and spam folder."
)

# Sliding-window rate limit parameters
_RATE_WINDOW_SECONDS = 15 * 60
_MAX_REQUESTS_PER_IP = 5
_MAX_REQUESTS_PER_EMAIL = 3

_rate_lock = threading.Lock()
_ip_hits: dict[str, deque[float]] = {}
_email_hits: dict[str, deque[float]] = {}

# In-process session-invalidation timestamp map: (account_type, account_id) -> UTC epoch float
# Updated ONLY when a password reset completes successfully.
_invalidation_lock = threading.Lock()
_last_reset_epochs: dict[tuple[str, int], float] = {}


def get_reset_expiry_minutes() -> int:
    raw = (os.getenv("PASSWORD_RESET_EXPIRY_MINUTES") or "20").strip()
    try:
        mins = int(raw)
    except ValueError:
        mins = 20
    return max(15, min(mins, 30))


def generate_raw_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _prune_window(bucket: deque[float], now: float) -> None:
    cutoff = now - _RATE_WINDOW_SECONDS
    while bucket and bucket[0] <= cutoff:
        bucket.popleft()


def check_and_record_rate_limit(email: str, request_ip: str) -> bool:
    """
    Return True if the request is allowed, False if rate-limited.
    Enforces per-IP and per-email limits over a 15-minute sliding window.
    """
    norm_email = (email or "").strip().lower()
    norm_ip = (request_ip or "unknown").strip()[:45]
    now = time.monotonic()

    with _rate_lock:
        ip_q = _ip_hits.setdefault(norm_ip, deque())
        em_q = _email_hits.setdefault(norm_email, deque())
        _prune_window(ip_q, now)
        _prune_window(em_q, now)

        if len(ip_q) >= _MAX_REQUESTS_PER_IP or len(em_q) >= _MAX_REQUESTS_PER_EMAIL:
            return False

        ip_q.append(now)
        em_q.append(now)
        return True


def reset_rate_limiter_state() -> None:
    """Helper used exclusively by automated unit tests."""
    with _rate_lock:
        _ip_hits.clear()
        _email_hits.clear()
    with _invalidation_lock:
        _last_reset_epochs.clear()


def _record_session_invalidation(account_type: str, account_id: int, reset_epoch: float | None = None) -> None:
    ts = reset_epoch if reset_epoch is not None else datetime.now(timezone.utc).timestamp()
    with _invalidation_lock:
        key = (account_type, int(account_id))
        prev = _last_reset_epochs.get(key, 0.0)
        if ts > prev:
            _last_reset_epochs[key] = ts


def get_last_completed_reset_epoch(account_type: str, account_id: int) -> float | None:
    """
    Return the UTC epoch of the most recent SUCCESSFULLY COMPLETED password reset
    (MAX(USED_AT)) for the given account. Never considers REVOKED_AT.
    """
    with _invalidation_lock:
        cached = _last_reset_epochs.get((account_type, int(account_id)))
    if cached is not None:
        return cached

    if account_type == "STAFF":
        sql = (
            "SELECT MAX(USED_AT) FROM PASSWORD_RESET_TOKEN "
            "WHERE ACCOUNT_TYPE = 'STAFF' AND STAFF_ID = :id AND USED_AT IS NOT NULL"
        )
    else:
        sql = (
            "SELECT MAX(USED_AT) FROM PASSWORD_RESET_TOKEN "
            "WHERE ACCOUNT_TYPE = 'USER' AND USER_ID = :id AND USED_AT IS NOT NULL"
        )

    try:
        with oracle_cursor() as (_, cursor):
            cursor.execute(sql, {"id": int(account_id)})
            row = cursor.fetchone()
            val = row[0] if row else None
            if isinstance(val, datetime):
                dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            return None
    except Exception as exc:
        logger.debug("Session reset lookup skipped (%s).", type(exc).__name__)
        return None


def is_session_invalidated_by_reset(account_type: str, account_id: int, login_at: float | None) -> bool:
    """Return True only if a password reset completed strictly after login_at."""
    if login_at is None:
        return False
    last_reset = get_last_completed_reset_epoch(account_type, account_id)
    if last_reset is None:
        return False
    return float(login_at) < float(last_reset)


def _find_account_by_email(cursor, email: str) -> dict[str, Any] | None:
    mail = email.strip().lower()
    cursor.execute(
        """
        SELECT USER_ID, EMAIL, ACCOUNT_STATUS
        FROM USER_ACCOUNT
        WHERE LOWER(EMAIL) = :mail
        """,
        {"mail": mail},
    )
    user_row = cursor.fetchone()
    if user_row:
        uid, addr, status = user_row
        if status != "ACTIVE":
            return None
        return {"account_type": "USER", "account_id": int(uid), "email": addr}

    cursor.execute(
        """
        SELECT STAFF_ID, EMAIL, STAFF_ROLE
        FROM STAFF
        WHERE LOWER(EMAIL) = :mail
        """,
        {"mail": mail},
    )
    staff_row = cursor.fetchone()
    if staff_row:
        sid, addr, _role = staff_row
        return {"account_type": "STAFF", "account_id": int(sid), "email": addr}

    return None


def request_password_reset(email: str, request_ip: str = "unknown") -> dict[str, Any]:
    """
    Process a forgot-password request with neutral, enumeration-safe responses.
    Never logs raw tokens and NEVER sets USED_AT (so existing sessions stay valid).
    """
    cleaned_email = (email or "").strip().lower()
    if not check_and_record_rate_limit(cleaned_email, request_ip):
        return {
            "accepted": False,
            "rate_limited": True,
            "message": "Too many password reset requests. Please wait 15 minutes before trying again.",
        }

    # Always return neutral response whether or not account exists or SMTP is configured
    neutral_resp = {
        "accepted": True,
        "rate_limited": False,
        "message": NEUTRAL_RESET_MESSAGE,
    }

    if not is_smtp_configured():
        logger.warning("Forgot-password request received, but SMTP is not configured.")
        return neutral_resp

    raw_token = generate_raw_token()
    token_hash = hash_token(raw_token)
    expiry_minutes = get_reset_expiry_minutes()
    now_utc = _utc_now_naive()
    expires_at = now_utc + timedelta(minutes=expiry_minutes)
    token_id: int | None = None
    target_email: str | None = None

    with oracle_cursor(commit=True) as (_, cursor):
        account = _find_account_by_email(cursor, cleaned_email)
        if not account:
            return neutral_resp

        target_email = account["email"]
        atype = account["account_type"]
        aid = account["account_id"]

        # Revoke prior unused tokens WITHOUT touching USED_AT (preserves active sessions!)
        if atype == "USER":
            cursor.execute(
                """
                UPDATE PASSWORD_RESET_TOKEN
                SET REVOKED_AT = :now_utc
                WHERE ACCOUNT_TYPE = 'USER' AND USER_ID = :aid
                  AND USED_AT IS NULL AND REVOKED_AT IS NULL
                """,
                {"now_utc": now_utc, "aid": aid},
            )
            uid_val, sid_val = aid, None
        else:
            cursor.execute(
                """
                UPDATE PASSWORD_RESET_TOKEN
                SET REVOKED_AT = :now_utc
                WHERE ACCOUNT_TYPE = 'STAFF' AND STAFF_ID = :aid
                  AND USED_AT IS NULL AND REVOKED_AT IS NULL
                """,
                {"now_utc": now_utc, "aid": aid},
            )
            uid_val, sid_val = None, aid

        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO PASSWORD_RESET_TOKEN
                (ACCOUNT_TYPE, USER_ID, STAFF_ID, TOKEN_HASH, EXPIRES_AT, REQUEST_IP, CREATED_AT)
            VALUES
                (:atype, :uid_val, :sid_val, :thash, :expires_at, :ip, :now_utc)
            RETURNING TOKEN_ID INTO :new_id
            """,
            {
                "atype": atype,
                "uid_val": uid_val,
                "sid_val": sid_val,
                "thash": token_hash,
                "expires_at": expires_at,
                "ip": (request_ip or "unknown")[:45],
                "now_utc": now_utc,
                "new_id": new_id_var,
            },
        )
        token_id = int(new_id_var.getvalue()[0])

    reset_url = build_reset_url(raw_token)
    sent = send_password_reset_email(target_email, reset_url, expiry_minutes)
    if not sent and token_id is not None:
        # Revoke undelivered token so it cannot linger as an active reset credential
        try:
            with oracle_cursor(commit=True) as (_, cursor):
                cursor.execute(
                    """
                    UPDATE PASSWORD_RESET_TOKEN
                    SET REVOKED_AT = :now_utc
                    WHERE TOKEN_ID = :tid AND USED_AT IS NULL
                    """,
                    {"now_utc": _utc_now_naive(), "tid": token_id},
                )
        except Exception as exc:
            logger.warning("Failed to revoke undelivered reset token (%s).", type(exc).__name__)

    return neutral_resp


def _evaluate_token_row(row: tuple[Any, ...] | None) -> tuple[bool, str | None]:
    if not row:
        return False, "This password reset link is invalid or has not been issued."
    _token_id, _atype, _uid, _sid, expires_at, used_at, revoked_at = row
    if used_at is not None:
        return False, "This password reset link has already been used. Please request a new one."
    if revoked_at is not None:
        return False, "This password reset link is no longer valid because a newer request superseded it."
    exp_dt = expires_at if isinstance(expires_at, datetime) else None
    if exp_dt is None:
        return False, "This password reset link is invalid."
    if exp_dt.tzinfo is not None:
        exp_dt = exp_dt.astimezone(timezone.utc).replace(tzinfo=None)
    if exp_dt <= _utc_now_naive():
        return False, "This password reset link has expired. Please request a new one."
    return True, None


def validate_reset_token(raw_token: str) -> tuple[bool, str | None]:
    cleaned = (raw_token or "").strip()
    if len(cleaned) < 20 or len(cleaned) > 200:
        return False, "This password reset link is invalid."
    thash = hash_token(cleaned)
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            """
            SELECT TOKEN_ID, ACCOUNT_TYPE, USER_ID, STAFF_ID, EXPIRES_AT, USED_AT, REVOKED_AT
            FROM PASSWORD_RESET_TOKEN
            WHERE TOKEN_HASH = :thash
            """,
            {"thash": thash},
        )
        return _evaluate_token_row(cursor.fetchone())


def consume_reset_token_and_update_password(
    raw_token: str,
    new_password: str,
    *,
    include_role: bool = False,
) -> tuple[bool, str] | tuple[bool, str, str | None]:
    """
    Atomically verify & consume a reset token, update PASSWORD_HASH using Argon2id,
    revoke any remaining unused tokens for the account, and invalidate existing sessions.

    When include_role=True, returns (ok, message, resolved_role) where resolved_role
    comes strictly from the owning Oracle account row (never from user input) and is
    None on failure so redirects cannot leak account existence or role.
    """
    def _fail(msg: str) -> tuple[bool, str] | tuple[bool, str, str | None]:
        return (False, msg, None) if include_role else (False, msg)

    cleaned = (raw_token or "").strip()
    if len(cleaned) < 20 or len(cleaned) > 200:
        return _fail("This password reset link is invalid.")

    thash = hash_token(cleaned)
    now_dt = datetime.now(timezone.utc)
    now_utc = now_dt.replace(tzinfo=None)
    new_hash = hash_password(new_password)
    resolved_role: str | None = None

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            """
            SELECT TOKEN_ID, ACCOUNT_TYPE, USER_ID, STAFF_ID, EXPIRES_AT, USED_AT, REVOKED_AT
            FROM PASSWORD_RESET_TOKEN
            WHERE TOKEN_HASH = :thash
            """,
            {"thash": thash},
        )
        row = cursor.fetchone()
        valid, err_msg = _evaluate_token_row(row)
        if not valid or row is None:
            return _fail(err_msg or "This password reset link is invalid.")

        token_id, atype, uid, sid, _exp, _used, _rev = row
        aid = int(uid) if atype == "USER" else int(sid)

        # Atomic single-use consumption
        cursor.execute(
            """
            UPDATE PASSWORD_RESET_TOKEN
            SET USED_AT = :now_utc
            WHERE TOKEN_ID = :tid
              AND USED_AT IS NULL
              AND REVOKED_AT IS NULL
              AND EXPIRES_AT > :now_utc
            """,
            {"now_utc": now_utc, "tid": int(token_id)},
        )
        if cursor.rowcount != 1:
            return _fail("This password reset link has already been used or expired.")

        # Update password hash on the owning table
        if atype == "USER":
            cursor.execute(
                "UPDATE USER_ACCOUNT SET PASSWORD_HASH = :h WHERE USER_ID = :id",
                {"h": new_hash, "id": aid},
            )
            if cursor.rowcount != 1:
                raise RuntimeError("Target user account could not be updated.")
            cursor.execute(
                """
                UPDATE PASSWORD_RESET_TOKEN
                SET REVOKED_AT = :now_utc
                WHERE ACCOUNT_TYPE = 'USER' AND USER_ID = :id
                  AND TOKEN_ID <> :tid AND USED_AT IS NULL AND REVOKED_AT IS NULL
                """,
                {"now_utc": now_utc, "id": aid, "tid": int(token_id)},
            )
            resolved_role = "USER"
        else:
            cursor.execute(
                "UPDATE STAFF SET PASSWORD_HASH = :h WHERE STAFF_ID = :id",
                {"h": new_hash, "id": aid},
            )
            if cursor.rowcount != 1:
                raise RuntimeError("Target staff account could not be updated.")
            cursor.execute(
                "SELECT STAFF_ROLE FROM STAFF WHERE STAFF_ID = :id",
                {"id": aid},
            )
            role_row = cursor.fetchone()
            staff_role = str(role_row[0]).strip().upper() if role_row and role_row[0] else ""
            resolved_role = staff_role if staff_role in ("INVESTIGATOR", "ADMIN") else "USER"
            cursor.execute(
                """
                UPDATE PASSWORD_RESET_TOKEN
                SET REVOKED_AT = :now_utc
                WHERE ACCOUNT_TYPE = 'STAFF' AND STAFF_ID = :id
                  AND TOKEN_ID <> :tid AND USED_AT IS NULL AND REVOKED_AT IS NULL
                """,
                {"now_utc": now_utc, "id": aid, "tid": int(token_id)},
            )

    # Invalidate active sessions created prior to this completed reset
    _record_session_invalidation(atype, aid, now_dt.timestamp())
    success_msg = "Your password has been reset successfully. Please sign in with your new password."
    return (True, success_msg, resolved_role) if include_role else (True, success_msg)
