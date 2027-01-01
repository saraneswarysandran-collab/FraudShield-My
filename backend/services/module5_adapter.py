import copy
import logging
import os
from collections import Counter
from datetime import datetime
from typing import Any

from fastapi import HTTPException

from backend.database.mysql import get_connection as get_mysql_connection
from backend.database.postgresql import get_connection as get_postgresql_connection
from backend.services.notification_service import _build_visibility_clause

logger = logging.getLogger("fraudshield.module5")


def _map_pg_error(error: Exception, deleting: bool = False) -> HTTPException:
    """Map PostgreSQL/psycopg exceptions into safe HTTP status codes."""
    sqlstate = getattr(error, "sqlstate", None)
    logger.warning("PostgreSQL Module 5 error: %s (sqlstate=%s)", type(error).__name__, sqlstate)
    if sqlstate == "23505":
        return HTTPException(
            status_code=409,
            detail="A record with this unique combination already exists.",
        )
    if sqlstate == "23503":
        if deleting:
            return HTTPException(
                status_code=409,
                detail="Cannot delete this record because related records depend on it.",
            )
        return HTTPException(
            status_code=400,
            detail="Referenced notification record does not exist.",
        )
    if sqlstate in ("23514", "23502", "22P02"):
        return HTTPException(
            status_code=400,
            detail="Input violates a required field or database constraint.",
        )
    if sqlstate and sqlstate.startswith("08") or type(error).__name__ in ("OperationalError", "TimeoutError"):
        return HTTPException(
            status_code=503,
            detail="PostgreSQL database is currently unavailable.",
        )
    return HTTPException(
        status_code=500,
        detail="A PostgreSQL error occurred while processing the request.",
    )

# ==========================================================
# AIREL'S ORIGINAL DEMONSTRATION DATA (preserved from Module5)
# ==========================================================

DEMO_FRAUD_REPORTS: list[dict[str, Any]] = [
    {"report_id": "FR001", "category": "Online Shopping Scam", "date_reported": "2026-12-10", "status": "Verified"},
    {"report_id": "FR002", "category": "Job Scam", "date_reported": "2026-12-11", "status": "Pending"},
    {"report_id": "FR003", "category": "Investment Scam", "date_reported": "2026-12-11", "status": "Verified"},
    {"report_id": "FR004", "category": "Online Shopping Scam", "date_reported": "2026-12-12", "status": "Pending"},
    {"report_id": "FR005", "category": "Phishing Scam", "date_reported": "2026-12-13", "status": "Verified"},
    {"report_id": "FR006", "category": "Job Scam", "date_reported": "2026-12-14", "status": "Pending"},
    {"report_id": "FR007", "category": "Online Shopping Scam", "date_reported": "2026-12-15", "status": "Verified"},
]

DEMO_FRAUD_ALERTS: list[dict[str, Any]] = [
    {
        "alert_id": 1,
        "display_id": "AL001",
        "report_id": "FR001",
        "notif_type": "High Risk Account",
        "description": "Multiple reports involving a suspicious online shopping account.",
        "severity": "High",
        "date_created": "2026-12-10",
        "status": "Unread",
        "status_class": "orange",
    },
    {
        "alert_id": 2,
        "display_id": "AL002",
        "report_id": "FR002",
        "notif_type": "Repeated Pattern",
        "description": "Several job scam reports linked to similar recruitment messages.",
        "severity": "Medium",
        "date_created": "2026-12-11",
        "status": "Unread",
        "status_class": "orange",
    },
    {
        "alert_id": 3,
        "display_id": "AL003",
        "report_id": "FR003",
        "notif_type": "Investment Alert",
        "description": "Suspicious investment promotion reported by multiple users.",
        "severity": "High",
        "date_created": "2026-12-12",
        "status": "Read",
        "status_class": "blue",
    },
    {
        "alert_id": 4,
        "display_id": "AL004",
        "report_id": "FR005",
        "notif_type": "Phishing Domain",
        "description": "Potential phishing website reported for investigation.",
        "severity": "Low",
        "date_created": "2026-12-13",
        "status": "Resolved",
        "status_class": "green",
    },
]

# In-memory copy for demo alert status updates (never touches PostgreSQL)
_demo_alerts_state = copy.deepcopy(DEMO_FRAUD_ALERTS)


def get_data_mode() -> str:
    mode = os.getenv("MODULE5_DATA_MODE", "demo").strip().lower()
    return mode if mode in ("demo", "auto", "live") else "demo"


def _status_class(status: str) -> str:
    return (status or "unknown").strip().lower().replace(" ", "-")


def _severity_class(severity: str) -> str:
    return (severity or "low").strip().lower()



def _rows_as_dicts(cursor: Any, rows: list[Any]) -> list[dict[str, Any]]:
    """Convert tuple or dictionary cursor results into dictionaries."""
    if not rows:
        return []

    if isinstance(rows[0], dict):
        return rows

    columns = [
        getattr(column, "name", None) or column[0]
        for column in (cursor.description or [])
    ]
    return [dict(zip(columns, row)) for row in rows]


def _text(value: Any, fallback: str = "") -> str:
    """Safely convert nullable database values to text."""
    return fallback if value is None else str(value)


# ==========================================================
# ORIGINAL LIVE MYSQL & POSTGRESQL QUERIES (preserved)
# ==========================================================

def _live_get_fraud_reports() -> list[dict[str, Any]]:
    conn = get_mysql_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT
                fr.report_id,
                fr.user_id,
                fr.fraud_type_id,
                fr.staff_id,
                fr.report_title,
                fr.incident_date,
                fr.loss_amount,
                fr.report_status,
                ft.type_name
            FROM fraud_report fr
            JOIN fraud_type ft
                ON fr.fraud_type_id = ft.fraud_type_id
            ORDER BY fr.report_id DESC
        """)
        return _rows_as_dicts(cursor, list(cursor.fetchall()))
    finally:
        cursor.close()
        conn.close()


def _live_get_category_statistics() -> list[dict[str, Any]]:
    conn = get_mysql_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT
                ft.fraud_type_id,
                ft.type_name,
                COUNT(fr.report_id) AS total_reports,
                COALESCE(SUM(fr.loss_amount), 0) AS total_loss_amount
            FROM fraud_type ft
            LEFT JOIN fraud_report fr
                ON ft.fraud_type_id = fr.fraud_type_id
            GROUP BY ft.fraud_type_id, ft.type_name
            ORDER BY total_reports DESC
        """)
        return _rows_as_dicts(cursor, list(cursor.fetchall()))
    finally:
        cursor.close()
        conn.close()


def _live_get_monthly_trends() -> list[dict[str, Any]]:
    conn = get_mysql_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT
                DATE_FORMAT(incident_date, '%Y-%m') AS period,
                COUNT(*) AS total_reports,
                COALESCE(SUM(loss_amount), 0) AS total_loss_amount
            FROM fraud_report
            WHERE incident_date IS NOT NULL
            GROUP BY DATE_FORMAT(incident_date, '%Y-%m')
            ORDER BY period
        """)
        return _rows_as_dicts(cursor, list(cursor.fetchall()))
    finally:
        cursor.close()
        conn.close()


def _visibility_for_caller(user: dict[str, Any] | None) -> tuple[str, tuple[Any, ...]]:
    """Fail-closed wrapper around Stage 6 notification visibility rules."""
    if not user:
        return ("FALSE", ())
    return _build_visibility_clause(user)


def _live_get_notifications(user: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    vis_sql, vis_params = _visibility_for_caller(user)
    conn = get_postgresql_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            f"""
            SELECT notif_id, staffid, reportid, notif_type, message,
                   is_read, created_at, notification_status, resolved_at
            FROM fraud_notification
            WHERE {vis_sql}
            ORDER BY created_at DESC, notif_id DESC
            """,
            vis_params,
        )
        return _rows_as_dicts(cursor, list(cursor.fetchall()))
    finally:
        cursor.close()
        conn.close()


def _live_mark_notification_read(
    notif_id: int,
    user: dict[str, Any] | None = None,
) -> bool:
    vis_sql, vis_params = _visibility_for_caller(user)
    conn = get_postgresql_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            f"""
            UPDATE fraud_notification
            SET is_read = TRUE
            WHERE notif_id = %s AND {vis_sql}
            """,
            (int(notif_id),) + vis_params,
        )
        updated = cursor.rowcount > 0
        conn.commit()
        return updated
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


# ==========================================================
# DEMO BUILDERS (Airel's exact sample metrics)
# ==========================================================

def _build_demo_analytics() -> dict[str, Any]:
    reports = copy.deepcopy(DEMO_FRAUD_REPORTS)
    status_counts = Counter(r["status"] for r in reports)
    category_counts = Counter(r["category"] for r in reports)
    most_reported = category_counts.most_common(1)[0][0] if category_counts else "N/A"
    recent = [
        {**r, "status_class": _status_class(r["status"])}
        for r in reports[:5]
    ]
    trend_counts = Counter(r["date_reported"] for r in reports)
    sorted_dates = sorted(trend_counts.keys())
    return {
        "total_reports": len(reports),
        "pending_reports": status_counts.get("Pending", 0),
        "verified_reports": status_counts.get("Verified", 0),
        "most_reported_scam": most_reported,
        "recent_reports": recent,
        "category_labels": list(category_counts.keys()),
        "category_values": list(category_counts.values()),
        "status_labels": list(status_counts.keys()),
        "status_values": list(status_counts.values()),
        "trend_labels": sorted_dates,
        "trend_values": [trend_counts[d] for d in sorted_dates],
        "data_source": "demo",
        "mode_note": (
            "DEMO MODE: Displaying Airel's temporary mock fraud report data. "
            "Original MySQL/PostgreSQL integration code is preserved for live mode."
        ),
    }


def _build_live_analytics(reports: list[dict[str, Any]]) -> dict[str, Any]:
    status_counts = Counter(
        _text(r.get("report_status"), "Unknown").strip().title() or "Unknown"
        for r in reports
    )
    category_counts = Counter(_text(r.get("type_name"), "Unknown") for r in reports)
    most_reported = category_counts.most_common(1)[0][0] if category_counts else "N/A"
    recent = []
    for r in reports[:5]:
        status = _text(r.get("report_status"), "Unknown").strip().title() or "Unknown"
        inc_date = r["incident_date"]
        recent.append({
            "report_id": r.get("report_id"),
            "category": _text(r.get("type_name"), "Unknown"),
            "date_reported": inc_date.strftime("%Y-%m-%d") if hasattr(inc_date, "strftime") else "N/A",
            "status": status,
            "status_class": _status_class(status),
        })
    trend_counts = Counter(
        r["incident_date"].strftime("%Y-%m")
        for r in reports
        if hasattr(r.get("incident_date"), "strftime")
    )
    sorted_months = sorted(trend_counts.keys())
    return {
        "total_reports": len(reports),
        "pending_reports": status_counts.get("Pending", 0),
        "verified_reports": status_counts.get("Verified", 0),
        "most_reported_scam": most_reported,
        "recent_reports": recent,
        "category_labels": list(category_counts.keys()),
        "category_values": list(category_counts.values()),
        "status_labels": list(status_counts.keys()),
        "status_values": list(status_counts.values()),
        "trend_labels": sorted_months,
        "trend_values": [trend_counts[m] for m in sorted_months],
        "data_source": "live",
        "mode_note": None,
    }


def _build_demo_fraud_analysis() -> dict[str, Any]:
    category_counts = Counter(r["category"] for r in DEMO_FRAUD_REPORTS)
    total = len(DEMO_FRAUD_REPORTS)
    analysis = []
    for category, count in category_counts.most_common():
        pct = round((count / total) * 100, 1) if total else 0
        if pct >= 40:
            status = "High"
        elif pct >= 20:
            status = "Medium"
        else:
            status = "Low"
        analysis.append({
            "category": category,
            "total": count,
            "percentage": pct,
            "status": status,
            "status_class": _severity_class(status),
        })
    return {
        "total_categories": len(analysis),
        "top_category": analysis[0]["category"] if analysis else "N/A",
        "total_analysed": total,
        "category_analysis": analysis,
        "analysis_labels": [row["category"] for row in analysis],
        "analysis_values": [row["total"] for row in analysis],
        "data_source": "demo",
        "mode_note": (
            "DEMO MODE: Displaying Airel's temporary mock category analysis. "
            "Original MySQL query code is preserved for live mode."
        ),
    }


def _build_live_fraud_analysis(statistics: list[dict[str, Any]]) -> dict[str, Any]:
    total_analysed = sum(int(row.get("total_reports") or 0) for row in statistics)
    top_category = (
        max(statistics, key=lambda r: int(r.get("total_reports") or 0)).get("type_name", "N/A")
        if total_analysed > 0 else "N/A"
    )
    analysis = []
    for row in statistics:
        cnt = int(row.get("total_reports") or 0)
        pct = round(cnt / total_analysed * 100, 2) if total_analysed > 0 else 0
        if cnt == 0:
            status, cls = "No Reports", "low"
        elif pct >= 50:
            status, cls = "High Frequency", "high"
        elif pct >= 20:
            status, cls = "Moderate Frequency", "medium"
        else:
            status, cls = "Low Frequency", "low"
        analysis.append({
            "category": _text(row.get("type_name"), "Unknown"),
            "total": cnt,
            "percentage": pct,
            "status": status,
            "status_class": cls,
        })
    return {
        "total_categories": len(statistics),
        "top_category": top_category,
        "total_analysed": total_analysed,
        "category_analysis": analysis,
        "analysis_labels": [_text(row.get("type_name"), "Unknown") for row in statistics],
        "analysis_values": [int(row.get("total_reports") or 0) for row in statistics],
        "data_source": "live",
        "mode_note": None,
    }


# ==========================================================
# PUBLIC ADAPTER METHODS (Demo / Auto / Live)
# ==========================================================

def _build_pg_fallback_analytics(rows: list[dict[str, Any]], mysql_error_name: str) -> dict[str, Any]:
    """Build honest live analytics from PostgreSQL fraud_analyze when MySQL is unreachable."""
    category_counts: dict[str, int] = {}
    trend_counts: dict[str, int] = {}
    total_reports = 0
    total_suspicious = 0
    total_neutralized = 0
    recent = []
    for r in rows:
        label = f"Fraud Type #{r.get('fraudtypeid')}"
        cnt = int(r.get("total_report") or 0)
        total_reports += cnt
        total_suspicious += int(r.get("total_suspicious") or 0)
        total_neutralized += int(r.get("total_neutralized") or 0)
        category_counts[label] = category_counts.get(label, 0) + cnt
        pstart = r.get("period_start")
        period = pstart.strftime("%Y-%m") if hasattr(pstart, "strftime") else str(pstart or "N/A")
        trend_counts[period] = trend_counts.get(period, 0) + cnt
        recent.append({
            "report_id": f"AN-{r.get('analyze_id')}",
            "category": label,
            "date_reported": str(pstart or "N/A"),
            "status": str(r.get("period_type") or "Stored"),
            "status_class": _status_class(str(r.get("period_type") or "Stored")),
        })
    most_reported = max(category_counts, key=category_counts.get) if category_counts else "N/A"
    sorted_periods = sorted(trend_counts.keys())
    return {
        "total_reports": total_reports,
        "pending_reports": total_suspicious,
        "verified_reports": total_neutralized,
        "most_reported_scam": most_reported,
        "recent_reports": recent[:5],
        "category_labels": list(category_counts.keys()),
        "category_values": list(category_counts.values()),
        "status_labels": ["Suspicious", "Neutralized"],
        "status_values": [total_suspicious, total_neutralized],
        "trend_labels": sorted_periods,
        "trend_values": [trend_counts[p] for p in sorted_periods],
        "data_source": "live",
        "mode_note": (
            f"MySQL unavailable ({mysql_error_name}); displaying live stored summary rows "
            "from PostgreSQL fraud_analyze table."
        ),
    }


def _build_pg_fallback_analysis(rows: list[dict[str, Any]], mysql_error_name: str) -> dict[str, Any]:
    category_counts: dict[str, int] = {}
    for r in rows:
        label = f"Fraud Type #{r.get('fraudtypeid')}"
        category_counts[label] = category_counts.get(label, 0) + int(r.get("total_report") or 0)
    total_analysed = sum(category_counts.values())
    top_category = max(category_counts, key=category_counts.get) if total_analysed > 0 else "N/A"
    analysis = []
    for cat, cnt in sorted(category_counts.items(), key=lambda item: item[1], reverse=True):
        pct = round(cnt / total_analysed * 100, 2) if total_analysed > 0 else 0
        if cnt == 0:
            status, cls = "No Reports", "low"
        elif pct >= 50:
            status, cls = "High Frequency", "high"
        elif pct >= 20:
            status, cls = "Moderate Frequency", "medium"
        else:
            status, cls = "Low Frequency", "low"
        analysis.append({
            "category": cat,
            "total": cnt,
            "percentage": pct,
            "status": status,
            "status_class": cls,
        })
    return {
        "total_categories": len(analysis),
        "top_category": top_category,
        "total_analysed": total_analysed,
        "category_analysis": analysis,
        "analysis_labels": [row["category"] for row in analysis],
        "analysis_values": [row["total"] for row in analysis],
        "data_source": "live",
        "mode_note": (
            f"MySQL unavailable ({mysql_error_name}); displaying live stored rows "
            "from PostgreSQL fraud_analyze table."
        ),
    }


def get_analytics_payload() -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            reports = _live_get_fraud_reports()
            return _build_live_analytics(reports)
        except Exception as err:
            try:
                pg_rows = list_analytics()
                return _build_pg_fallback_analytics(pg_rows, type(err).__name__)
            except Exception:
                if mode == "live":
                    raise _map_pg_error(err)
            payload = _build_demo_analytics()
            payload["mode_note"] = (
                f"DEMO MODE: MySQL unavailable ({type(err).__name__}); "
                "displaying Airel's temporary mock data."
            )
            return payload
    return _build_demo_analytics()


def get_fraud_analysis_payload() -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            stats = _live_get_category_statistics()
            return _build_live_fraud_analysis(stats)
        except Exception as err:
            try:
                pg_rows = list_analytics()
                return _build_pg_fallback_analysis(pg_rows, type(err).__name__)
            except Exception:
                if mode == "live":
                    raise _map_pg_error(err)
            payload = _build_demo_fraud_analysis()
            payload["mode_note"] = (
                f"DEMO MODE: MySQL unavailable ({type(err).__name__}); "
                "displaying Airel's temporary mock category analysis."
            )
            return payload
    return _build_demo_fraud_analysis()


def get_notifications_payload(
    search: str = "",
    notif_type: str = "",
    status: str = "",
    user: dict[str, Any] | None = None,
) -> dict[str, Any]:
    mode = get_data_mode()
    source_rows: list[dict[str, Any]]
    data_source = "demo"
    mode_note: str | None = (
        "DEMO MODE: Displaying Airel's temporary mock alert records. "
        "Original PostgreSQL integration code is preserved for live mode."
    )

    if mode in ("live", "auto"):
        try:
            raw_rows = _live_get_notifications(user=user)
            source_rows = []
            for row in raw_rows:
                notification_status = _text(row.get("notification_status")).strip().lower()
                if notification_status == "resolved":
                    display_status, s_cls = "Resolved", "green"
                elif row.get("is_read") in (True, 1, "1", "true", "True", "TRUE"):
                    display_status, s_cls = "Read", "blue"
                else:
                    display_status, s_cls = "Unread", "orange"
                created = row.get("created_at")
                source_rows.append({
                    "alert_id": row.get("notif_id"),
                    "display_id": _text(row.get("notif_id"), "N/A"),
                    "report_id": _text(row.get("reportid"), "N/A"),
                    "description": _text(row.get("message")),
                    "notif_type": _text(row.get("notif_type"), "Other"),
                    "severity": "—",
                    "date_created": (
                        created.strftime("%d %b %Y, %H:%M")
                        if isinstance(created, datetime) else str(created)
                    ),
                    "status": display_status,
                    "status_class": s_cls,
                })
            data_source = "live"
            mode_note = None
        except Exception as err:
            if mode == "live":
                raise
            source_rows = copy.deepcopy(_demo_alerts_state)
            mode_note = (
                f"DEMO MODE: PostgreSQL unavailable ({type(err).__name__}); "
                "displaying Airel's temporary mock alert records."
            )
    else:
        source_rows = copy.deepcopy(_demo_alerts_state)

    total_alerts = len(source_rows)
    unread_alerts = sum(1 for r in source_rows if _text(r.get("status")).lower() == "unread")
    resolved_alerts = sum(1 for r in source_rows if _text(r.get("status")).lower() == "resolved")
    notification_types = sorted({r["notif_type"] for r in source_rows})

    keyword = (search or "").strip().lower()
    filtered = []
    for row in source_rows:
        matches_search = (
            not keyword
            or keyword in _text(row.get("description")).lower()
            or keyword in _text(row.get("display_id")).lower()
            or keyword in _text(row.get("report_id")).lower()
            or keyword in _text(row.get("notif_type")).lower()
        )
        matches_type = not notif_type or row["notif_type"] == notif_type
        matches_status = not status or row["status"] == status
        if matches_search and matches_type and matches_status:
            filtered.append(row)

    return {
        "total_alerts": total_alerts,
        "unread_alerts": unread_alerts,
        "resolved_alerts": resolved_alerts,
        "alerts": filtered,
        "notification_types": notification_types,
        "search": search,
        "notif_type": notif_type,
        "status": status,
        "data_source": data_source,
        "mode_note": mode_note,
    }


def mark_alert_read(
    alert_id: int,
    user: dict[str, Any] | None = None,
) -> dict[str, Any]:
    mode = get_data_mode()
    if mode == "live":
        updated = _live_mark_notification_read(alert_id, user=user)
        return {"updated": updated, "data_source": "live"}

    if mode == "auto":
        try:
            updated = _live_mark_notification_read(alert_id, user=user)
            return {"updated": updated, "data_source": "live"}
        except Exception:
            pass

    for item in _demo_alerts_state:
        if int(item["alert_id"]) == int(alert_id):
            if item["status"] == "Unread":
                item["status"] = "Read"
                item["status_class"] = "blue"
            return {"updated": True, "data_source": "demo"}
    return {"updated": False, "data_source": "demo"}

# ==========================================================
# MODULE 5 DATABASE CRUD HELPERS
# Uses the existing PostgreSQL connection and existing tables.
# ==========================================================

def _pg_one(sql: str, params: tuple = ()):
    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        cursor.execute(sql, params)
        row = cursor.fetchone()
        result = _rows_as_dicts(cursor, [row])[0] if row is not None else None
        conn.commit()
        return result
    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_pg_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _pg_all(sql: str, params: tuple = ()):
    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        cursor.execute(sql, params)
        return _rows_as_dicts(cursor, list(cursor.fetchall()))
    except Exception as err:
        raise _map_pg_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _pg_delete(sql: str, params: tuple = ()) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_postgresql_connection()
        cursor = conn.cursor()
        cursor.execute(sql, params)
        deleted = cursor.rowcount > 0
        conn.commit()
        return deleted
    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_pg_error(err, deleting=True)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _update_returning(table: str, id_column: str, record_id: int, fields: dict, allowed: set):
    clean = {k: v for k, v in fields.items() if k in allowed}
    if not clean:
        return _pg_one(f"SELECT * FROM {table} WHERE {id_column} = %s", (record_id,))
    assignments = ", ".join(f"{key} = %s" for key in clean)
    return _pg_one(
        f"UPDATE {table} SET {assignments} WHERE {id_column} = %s RETURNING *",
        tuple(clean.values()) + (record_id,),
    )


# Notifications: CRUD
def create_notification(data: dict):
    return _pg_one("""
        INSERT INTO fraud_notification
            (staffid, reportid, notif_type, message, is_read, notification_status)
        VALUES (%s, %s, %s, %s, FALSE, 'Active')
        RETURNING *
    """, (data.get("staffid"), data["reportid"], data["notif_type"].strip(), data["message"].strip()))


def list_notifications(
    search=None,
    status=None,
    is_read=None,
    notif_type=None,
    user: dict[str, Any] | None = None,
):
    vis_sql, vis_params = _visibility_for_caller(user)
    sql = f"SELECT * FROM fraud_notification WHERE {vis_sql}"
    params = list(vis_params)
    if search:
        sql += " AND (message ILIKE %s OR notif_type ILIKE %s OR CAST(reportid AS TEXT) ILIKE %s)"
        params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
    if status:
        sql += " AND notification_status = %s"
        params.append(status)
    if is_read is not None:
        sql += " AND is_read = %s"
        params.append(is_read)
    if notif_type:
        sql += " AND notif_type = %s"
        params.append(notif_type)
    sql += " ORDER BY created_at DESC, notif_id DESC"
    return _pg_all(sql, tuple(params))


def get_notification(notif_id: int, user: dict[str, Any] | None = None):
    vis_sql, vis_params = _visibility_for_caller(user)
    return _pg_one(
        f"SELECT * FROM fraud_notification WHERE notif_id = %s AND {vis_sql}",
        (notif_id,) + vis_params,
    )


def update_notification(notif_id: int, fields: dict):
    if any(fields.get(k) is None for k in ("notif_type", "message") if k in fields):
        raise ValueError("Notification type and message cannot be null.")
    return _update_returning(
        "fraud_notification", "notif_id", notif_id, fields,
        {"staffid", "notif_type", "message", "is_read", "notification_status", "resolved_at"},
    )


def delete_notification(notif_id: int):
    return _pg_delete("DELETE FROM fraud_notification WHERE notif_id = %s", (notif_id,))


def resolve_notification(notif_id: int):
    return _pg_one("""
        UPDATE fraud_notification
        SET notification_status = 'Resolved',
            is_read = TRUE,
            resolved_at = COALESCE(resolved_at, CURRENT_TIMESTAMP)
        WHERE notif_id = %s
        RETURNING *
    """, (notif_id,))


# Stored analytics: CRUD
def create_analytics(data: dict):
    if data["period_end"] <= data["period_start"]:
        raise ValueError("Invalid analytics period.")
    return _pg_one("""
        INSERT INTO fraud_analyze
            (fraudtypeid, total_report, total_loss_amount, total_suspicious,
             total_neutralized, period_type, period_start, period_end)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING *
    """, (
        data["fraudtypeid"], data["total_report"], data["total_loss_amount"],
        data["total_suspicious"], data["total_neutralized"], data["period_type"],
        data["period_start"], data["period_end"],
    ))


def list_analytics(period_type=None, period_start=None, period_end=None):
    sql = "SELECT * FROM fraud_analyze WHERE TRUE"
    params = []
    if period_type:
        sql += " AND period_type = %s"
        params.append(period_type)
    if period_start:
        sql += " AND period_start >= %s"
        params.append(period_start)
    if period_end:
        sql += " AND period_end <= %s"
        params.append(period_end)
    sql += " ORDER BY period_start DESC, analyze_id DESC"
    return _pg_all(sql, tuple(params))


def get_analytics_record(analyze_id: int):
    return _pg_one("SELECT * FROM fraud_analyze WHERE analyze_id = %s", (analyze_id,))


def update_analytics(analyze_id: int, fields: dict):
    return _update_returning(
        "fraud_analyze", "analyze_id", analyze_id, fields,
        {"total_report", "total_loss_amount", "total_suspicious", "total_neutralized"},
    )


def delete_analytics(analyze_id: int):
    return _pg_delete("DELETE FROM fraud_analyze WHERE analyze_id = %s", (analyze_id,))


# Neutralized records: CRUD
def create_neutralized(data: dict):
    return _pg_one("""
        INSERT INTO neutralized
            (notif_id, suspiciousid, caseid, action_taken, staffid, public_noted)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING *
    """, (
        data["notif_id"], data["suspiciousid"], data.get("caseid"),
        data["action_taken"].strip(), data["staffid"], data.get("public_noted"),
    ))


def list_neutralized():
    return _pg_all("""
        SELECT n.*, fn.reportid, fn.notif_type, fn.notification_status
        FROM neutralized n
        JOIN fraud_notification fn ON n.notif_id = fn.notif_id
        ORDER BY n.neutralized_date DESC, n.neutralizedid DESC
    """)


def get_neutralized(neutralizedid: int):
    return _pg_one("SELECT * FROM neutralized WHERE neutralizedid = %s", (neutralizedid,))


def update_neutralized(neutralizedid: int, fields: dict):
    return _update_returning(
        "neutralized", "neutralizedid", neutralizedid, fields,
        {"notif_id", "suspiciousid", "caseid", "action_taken", "staffid", "public_noted"},
    )


def delete_neutralized(neutralizedid: int):
    return _pg_delete("DELETE FROM neutralized WHERE neutralizedid = %s", (neutralizedid,))

