"""
Core Event-Driven Notification Service for FraudShieldMY (Stage 6B).

Reuses the migrated PostgreSQL `public.fraud_notification` table (Option A) with:
  - Strict role-based & ownership-enforced SQL WHERE clauses (USER / INVESTIGATOR / ADMIN)
  - Separate private vs. broadcast investigator semantics (`is_broadcast` + `staffid`)
  - Deterministic recipient-scoped `event_key` deduplication via partial unique index
  - Safe internal relative `target_url` validation (blocks open redirects)
  - Non-blocking best-effort emission (PostgreSQL outages never break caller CRUD)
  - Legacy Module 5 compatibility (all 7 original rows have recipient_role IS NULL -> ADMIN only)
"""

import logging
from datetime import datetime
from typing import Any

from fastapi import HTTPException

from backend.auth.dependencies import ROLE_ADMIN, ROLE_INVESTIGATOR, ROLE_USER
from backend.database.postgresql import get_connection as get_postgresql_connection

logger = logging.getLogger("fraudshield.notifications")

ALLOWED_RECIPIENT_ROLES = {"USER", "INVESTIGATOR", "ADMIN", "ALL"}
ALLOWED_PRIORITIES = {"Low", "Normal", "High", "Critical"}


def _rows_as_dicts(cursor: Any, rows: list[Any]) -> list[dict[str, Any]]:
    if not rows:
        return []
    if isinstance(rows[0], dict):
        return [_serialize_notif_row(r) for r in rows]
    columns = [
        getattr(col, "name", None) or col[0]
        for col in (cursor.description or [])
    ]
    return [_serialize_notif_row(dict(zip(columns, row))) for row in rows]


def _serialize_notif_row(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    for key in ("created_at", "resolved_at"):
        val = out.get(key)
        if isinstance(val, datetime):
            out[key] = val.isoformat()
    return out


def validate_target_url(target_url: str | None) -> str | None:
    """
    Allow only safe internal relative paths starting with a single '/'.
    Rejects protocol-relative URLs ('//'), backslashes, control characters,
    schemes, and oversized values to prevent open redirects.
    """
    if target_url is None:
        return None
    cleaned = str(target_url).strip()
    if not cleaned:
        return None
    if len(cleaned) > 255:
        raise ValueError("target_url must not exceed 255 characters.")
    if (
        not cleaned.startswith("/")
        or cleaned.startswith("//")
        or "\\" in cleaned
        or "\r" in cleaned
        or "\n" in cleaned
        or "\x00" in cleaned
    ):
        raise ValueError("target_url must be a safe internal path starting with '/'.")
    path_only = cleaned.split("?", 1)[0].split("#", 1)[0]
    if ":" in path_only:
        raise ValueError("target_url must not contain a URI scheme.")
    return cleaned


def validate_recipient_scope(
    recipient_role: str,
    user_id: int | None,
    staffid: int | None,
    is_broadcast: bool,
) -> tuple[str, int | None, int | None, bool]:
    """Enforce Python-side validation mirroring chk_notification_scope_integrity."""
    role = (recipient_role or "").strip().upper()
    if role not in ALLOWED_RECIPIENT_ROLES:
        raise ValueError(
            f"Invalid recipient_role '{recipient_role}'. Allowed: {sorted(ALLOWED_RECIPIENT_ROLES)}."
        )

    bcast = bool(is_broadcast)
    uid = int(user_id) if user_id is not None else None
    sid = int(staffid) if staffid is not None else None

    if uid is not None and uid < 1:
        raise ValueError("user_id must be a positive integer.")
    if sid is not None and sid < 1:
        raise ValueError("staffid must be a positive integer.")

    if role == "USER":
        if uid is None or bcast:
            raise ValueError("USER notifications require a positive user_id and is_broadcast=False.")
        sid = None
    elif role == "INVESTIGATOR":
        if bcast and sid is not None:
            raise ValueError("INVESTIGATOR broadcast notifications must have staffid=None.")
        if not bcast and sid is None:
            raise ValueError("Private INVESTIGATOR notifications require a positive staffid.")
        uid = None
    elif role == "ALL":
        if not bcast:
            raise ValueError("ALL-role notifications require is_broadcast=True.")
        uid = None
        sid = None
    elif role == "ADMIN":
        uid = None

    return role, uid, sid, bcast


def validate_priority(priority: str | None) -> str:
    cleaned = (priority or "Normal").strip().title()
    if cleaned not in ALLOWED_PRIORITIES:
        raise ValueError(
            f"Invalid priority '{priority}'. Allowed: {sorted(ALLOWED_PRIORITIES)}."
        )
    return cleaned


def build_event_key(
    source: str,
    entity_id: Any,
    action: str,
    recipient_role: str,
    recipient_target: Any = "all",
) -> str:
    """
    Build a deterministic, recipient-scoped event key so one event can emit
    separate USER, INVESTIGATOR, and ADMIN notifications without collision.
    """
    raw = f"{source}:{entity_id}:{action}:{recipient_role.upper()}:{recipient_target}"
    return raw.strip()[:160]


def _build_visibility_clause(user: dict[str, Any]) -> tuple[str, tuple[Any, ...]]:
    """
    Build the mandatory backend RBAC & ownership WHERE clause.
    Fail-closed for unknown roles.
    """
    role = (user or {}).get("role")
    uid = (user or {}).get("user_id")

    if role == ROLE_USER and uid:
        return (
            "(recipient_role = 'USER' AND user_id = %s AND is_broadcast = FALSE)",
            (int(uid),),
        )

    if role == ROLE_INVESTIGATOR and uid:
        return (
            "("
            "(recipient_role = 'INVESTIGATOR' AND is_broadcast = FALSE AND staffid = %s) "
            "OR (recipient_role = 'INVESTIGATOR' AND is_broadcast = TRUE AND staffid IS NULL) "
            "OR (recipient_role = 'ALL' AND is_broadcast = TRUE)"
            ")",
            (int(uid),),
        )

    if role == ROLE_ADMIN:
        return (
            "(recipient_role IN ('ADMIN', 'ALL') OR recipient_role IS NULL)",
            (),
        )

    return ("FALSE", ())


def emit_notification(
    *,
    recipient_role: str,
    notif_type: str,
    message: str,
    title: str | None = None,
    priority: str = "Normal",
    user_id: int | None = None,
    staffid: int | None = None,
    is_broadcast: bool = False,
    reportid: int | None = None,
    target_url: str | None = None,
    source_module: str | None = None,
    event_key: str | None = None,
) -> dict[str, Any]:
    """
    Create an event-driven notification safely and idempotently.

    - Validates inputs loudly (raises ValueError on invalid role, priority, URL, or scope).
    - Deduplicates using the partial unique index on `event_key WHERE event_key IS NOT NULL`.
    - Handles PostgreSQL outages gracefully without breaking caller workflows.
    """
    role, uid, sid, bcast = validate_recipient_scope(
        recipient_role, user_id, staffid, is_broadcast
    )
    prio = validate_priority(priority)
    safe_url = validate_target_url(target_url)

    n_type = (notif_type or "").strip()
    if not n_type or len(n_type) > 50:
        raise ValueError("notif_type must be 1–50 characters.")
    msg = (message or "").strip()
    if not msg:
        raise ValueError("message must not be empty.")
    ttl = title.strip()[:160] if isinstance(title, str) and title.strip() else None
    src = source_module.strip()[:30] if isinstance(source_module, str) and source_module.strip() else None
    ev_key = event_key.strip()[:160] if isinstance(event_key, str) and event_key.strip() else None
    rid = int(reportid) if reportid is not None else None
    if rid is not None and rid < 1:
        raise ValueError("reportid must be a positive integer or None.")

    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        if ev_key is not None:
            cursor.execute(
                """
                INSERT INTO public.fraud_notification (
                    staffid, user_id, recipient_role, is_broadcast,
                    reportid, notif_type, title, message, priority,
                    target_url, source_module, event_key,
                    is_read, notification_status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, FALSE, 'Active')
                ON CONFLICT (event_key) WHERE event_key IS NOT NULL DO NOTHING
                RETURNING *
                """,
                (sid, uid, role, bcast, rid, n_type, ttl, msg, prio, safe_url, src, ev_key),
            )
        else:
            cursor.execute(
                """
                INSERT INTO public.fraud_notification (
                    staffid, user_id, recipient_role, is_broadcast,
                    reportid, notif_type, title, message, priority,
                    target_url, source_module, event_key,
                    is_read, notification_status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NULL, FALSE, 'Active')
                RETURNING *
                """,
                (sid, uid, role, bcast, rid, n_type, ttl, msg, prio, safe_url, src),
            )
        row = cursor.fetchone()
        conn.commit()
        if row is None:
            return {"created": False, "duplicate": True, "notification": None}
        return {
            "created": True,
            "duplicate": False,
            "notification": _rows_as_dicts(cursor, [row])[0],
        }
    except Exception as err:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        logger.warning("Non-blocking notification emission failed (%s).", type(err).__name__)
        return {
            "created": False,
            "duplicate": False,
            "notification": None,
            "error": "Notification service temporarily unavailable.",
        }
    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def list_for_user(
    user: dict[str, Any],
    *,
    page: int = 1,
    page_size: int = 20,
    category: str | None = None,
    priority: str | None = None,
    is_read: bool | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    """Return paginated notifications strictly scoped to the authenticated user."""
    safe_page = max(1, int(page))
    safe_size = max(1, min(int(page_size), 100))
    offset = (safe_page - 1) * safe_size

    vis_sql, vis_params = _build_visibility_clause(user)
    where_parts = [vis_sql]
    params: list[Any] = list(vis_params)

    if category:
        where_parts.append("notif_type = %s")
        params.append(category.strip())
    if priority:
        prio = validate_priority(priority)
        where_parts.append("priority = %s")
        params.append(prio)
    if is_read is not None:
        where_parts.append("is_read = %s")
        params.append(bool(is_read))
    if search and search.strip():
        kw = f"%{search.strip()}%"
        where_parts.append(
            "(message ILIKE %s OR COALESCE(title, '') ILIKE %s OR notif_type ILIKE %s)"
        )
        params.extend([kw, kw, kw])

    where_sql = " AND ".join(where_parts)

    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()

        cursor.execute(
            f"SELECT COUNT(*) FROM public.fraud_notification WHERE {where_sql}",
            tuple(params),
        )
        count_row = cursor.fetchone()
        total = int(count_row[0] if not isinstance(count_row, dict) else list(count_row.values())[0])

        cursor.execute(
            f"""
            SELECT * FROM public.fraud_notification
            WHERE {where_sql}
            ORDER BY created_at DESC, notif_id DESC
            LIMIT %s OFFSET %s
            """,
            tuple(params) + (safe_size, offset),
        )
        items = _rows_as_dicts(cursor, list(cursor.fetchall()))
        total_pages = max(1, (total + safe_size - 1) // safe_size)

        return {
            "notifications": items,
            "page": safe_page,
            "page_size": safe_size,
            "total": total,
            "total_pages": total_pages,
        }
    except HTTPException:
        raise
    except Exception as err:
        logger.warning("Failed to list notifications (%s).", type(err).__name__)
        raise HTTPException(
            status_code=503,
            detail="Notification service is currently unavailable.",
        )
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def unread_count_for_user(user: dict[str, Any]) -> int:
    """Return accurate unread notification count strictly scoped to the user."""
    vis_sql, vis_params = _build_visibility_clause(user)
    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT COUNT(*) FROM public.fraud_notification
            WHERE {vis_sql} AND is_read = FALSE
            """,
            vis_params,
        )
        row = cursor.fetchone()
        return int(row[0] if not isinstance(row, dict) else list(row.values())[0])
    except Exception as err:
        logger.warning("Failed to fetch unread count (%s).", type(err).__name__)
        raise HTTPException(
            status_code=503,
            detail="Notification service is currently unavailable.",
        )
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _set_read_state_for_user(
    user: dict[str, Any],
    notif_id: int,
    read_value: bool,
) -> dict[str, Any] | None:
    vis_sql, vis_params = _build_visibility_clause(user)
    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        cursor.execute(
            f"""
            UPDATE public.fraud_notification
            SET is_read = %s
            WHERE notif_id = %s AND {vis_sql}
            RETURNING *
            """,
            (bool(read_value), int(notif_id)) + vis_params,
        )
        row = cursor.fetchone()
        conn.commit()
        if row is None:
            return None
        return _rows_as_dicts(cursor, [row])[0]
    except Exception as err:
        if conn:
            conn.rollback()
        logger.warning("Failed to update notification read state (%s).", type(err).__name__)
        raise HTTPException(
            status_code=503,
            detail="Notification service is currently unavailable.",
        )
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def mark_read_for_user(user: dict[str, Any], notif_id: int) -> dict[str, Any] | None:
    """Mark a single notification as read if and only if visible to the caller."""
    return _set_read_state_for_user(user, notif_id, True)


def mark_unread_for_user(user: dict[str, Any], notif_id: int) -> dict[str, Any] | None:
    """Mark a single notification as unread if and only if visible to the caller."""
    return _set_read_state_for_user(user, notif_id, False)


def mark_all_read_for_user(user: dict[str, Any]) -> int:
    """Mark all unread notifications visible to the caller as read."""
    vis_sql, vis_params = _build_visibility_clause(user)
    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        cursor.execute(
            f"""
            UPDATE public.fraud_notification
            SET is_read = TRUE
            WHERE {vis_sql} AND is_read = FALSE
            """,
            vis_params,
        )
        updated = int(cursor.rowcount or 0)
        conn.commit()
        return updated
    except Exception as err:
        if conn:
            conn.rollback()
        logger.warning("Failed to mark all notifications read (%s).", type(err).__name__)
        raise HTTPException(
            status_code=503,
            detail="Notification service is currently unavailable.",
        )
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# ==========================================================
# CROSS-DATABASE RECIPIENT RESOLVERS (READ-ONLY, NON-FATAL)
# Never guess ownership; return None if unresolvable.
# ==========================================================

def resolve_oracle_staff_id_by_email(email: str | None) -> int | None:
    """Resolve an Oracle STAFF_ID from an exact case-insensitive email match."""
    cleaned = (email or "").strip().lower()
    if not cleaned:
        return None
    try:
        from backend.core.db_utils import oracle_cursor
        with oracle_cursor() as (_, cursor):
            cursor.execute(
                "SELECT STAFF_ID FROM STAFF WHERE LOWER(EMAIL) = :mail",
                {"mail": cleaned},
            )
            row = cursor.fetchone()
            return int(row[0]) if row and row[0] is not None else None
    except Exception as exc:
        logger.debug("Oracle staff email resolution skipped (%s).", type(exc).__name__)
        return None


def resolve_mysql_report_owner_id(report_id: int | None) -> int | None:
    """Resolve the owning public user_id from MySQL fraud_report."""
    if report_id is None or int(report_id) < 1:
        return None
    conn = None
    cursor = None
    try:
        from backend.database.mysql import get_connection as get_mysql_connection
        conn = get_mysql_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT user_id FROM fraud_report WHERE report_id = %s",
            (int(report_id),),
        )
        row = cursor.fetchone()
        if not row:
            return None
        uid = row["user_id"] if isinstance(row, dict) else row[0]
        return int(uid) if uid is not None and int(uid) > 0 else None
    except Exception as exc:
        logger.debug("MySQL report owner resolution skipped (%s).", type(exc).__name__)
        return None
    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def resolve_oracle_staff_for_sqlserver_investigator(investigator_id: int | None) -> int | None:
    """
    Map a SQL Server INVESTIGATOR row to an Oracle STAFF_ID using email matching.
    Never assumes SQL Server InvestigatorID equals Oracle STAFF_ID.
    """
    if investigator_id is None or int(investigator_id) < 1:
        return None
    try:
        from backend.services.module3_adapter import get_investigator_by_id_payload
        inv = get_investigator_by_id_payload(int(investigator_id))
        if not inv:
            return None
        email = inv.get("email") or inv.get("Email")
        return resolve_oracle_staff_id_by_email(email)
    except Exception as exc:
        logger.debug("Cross-DB investigator resolution skipped (%s).", type(exc).__name__)
        return None
