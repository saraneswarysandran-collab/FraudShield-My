"""
Module 2 Adapter - Fraud Incident Reporting (Adlina - MySQL).

Preserves the original SQL queries from:
  - Module2_Fraud_Reporting/backend/services/fraud_reports_service.py
  - Module2_Fraud_Reporting/backend/services/fraud_types_service.py

Reuses the central MySQL connector (backend/database/mysql.py with MYSQL_* env vars)
and supports DEMO MODE via MODULE2_DATA_MODE=demo|auto|live (default: 'demo').
"""

import copy
import logging
import os
from datetime import date
from decimal import Decimal
from typing import Any

from fastapi import HTTPException

from backend.database.mysql import get_connection as get_mysql_connection

logger = logging.getLogger("fraudshield.module2")

# ==========================================================
# FICTIONAL MALAYSIAN DEMO DATA (aligned with Module 5 IDs)
# ==========================================================

DEMO_FRAUD_TYPES: list[dict[str, Any]] = [
    {
        "fraud_type_id": 1,
        "type_name": "Online Shopping Scam",
        "description": "Fake e-commerce stores or sellers taking DuitNow/FPX payments without delivering goods.",
    },
    {
        "fraud_type_id": 2,
        "type_name": "Job Scam",
        "description": "Fraudulent part-time or task-based job offers requiring upfront deposits or fees.",
    },
    {
        "fraud_type_id": 3,
        "type_name": "Investment Scam",
        "description": "Unlicensed Telegram/WhatsApp schemes promising unrealistic guaranteed daily returns.",
    },
    {
        "fraud_type_id": 4,
        "type_name": "Phishing Scam",
        "description": "Fake bank, parcel-delivery, or LHDN websites designed to steal credentials and OTPs.",
    },
    {
        "fraud_type_id": 5,
        "type_name": "Macau Scam",
        "description": "Impersonation phone calls claiming to be PDRM, LHDN, or commercial banks.",
    },
]

DEMO_FRAUD_REPORTS: list[dict[str, Any]] = [
    {
        "report_id": 101,
        "user_id": 7,
        "fraud_type_id": 1,
        "staff_id": 3,
        "report_title": "Fake Smartphone Listing on Social Marketplace",
        "incident_description": "Transferred RM 1,200 via DuitNow for a discounted phone; seller blocked contact afterwards.",
        "incident_date": "2026-12-10",
        "loss_amount": 1200.00,
        "report_status": "Verified",
    },
    {
        "report_id": 102,
        "user_id": 8,
        "fraud_type_id": 2,
        "staff_id": 3,
        "report_title": "Online Task Review Job Deposit Scam",
        "incident_description": "Requested RM 450 registration fee to unlock commission tasks on WhatsApp.",
        "incident_date": "2026-12-11",
        "loss_amount": 450.00,
        "report_status": "Pending",
    },
    {
        "report_id": 103,
        "user_id": 7,
        "fraud_type_id": 3,
        "staff_id": 3,
        "report_title": "Guaranteed Gold Trading Telegram Group",
        "incident_description": "Promised 25% weekly return; withdrawal portal disappeared after initial transfer.",
        "incident_date": "2026-12-11",
        "loss_amount": 3500.00,
        "report_status": "Verified",
    },
    {
        "report_id": 104,
        "user_id": 9,
        "fraud_type_id": 4,
        "staff_id": None,
        "report_title": "Fake Parcel Delivery SMS Phishing Link",
        "incident_description": "Received SMS claiming RM 8.50 customs fee directing to a fake bank login page.",
        "incident_date": "2026-12-13",
        "loss_amount": 850.00,
        "report_status": "In Review",
    },
    {
        "report_id": 105,
        "user_id": 8,
        "fraud_type_id": 1,
        "staff_id": None,
        "report_title": "Unfulfilled Concert Ticket Purchase",
        "incident_description": "Paid RM 680 for two tickets; seller sent an invalid QR code screenshot.",
        "incident_date": "2026-12-15",
        "loss_amount": 680.00,
        "report_status": "Pending",
    },
]

_demo_types_state = copy.deepcopy(DEMO_FRAUD_TYPES)
_demo_reports_state = copy.deepcopy(DEMO_FRAUD_REPORTS)


def get_data_mode() -> str:
    mode = os.getenv("MODULE2_DATA_MODE", "demo").strip().lower()
    return mode if mode in ("demo", "auto", "live") else "demo"


def _serialize_report(row: dict[str, Any], type_map: dict[int, str] | None = None) -> dict[str, Any]:
    inc_date = row.get("incident_date")
    if isinstance(inc_date, date):
        inc_date_str = inc_date.isoformat()
    else:
        inc_date_str = str(inc_date) if inc_date else None

    loss = row.get("loss_amount")
    if isinstance(loss, Decimal):
        loss_val = float(loss)
    else:
        loss_val = float(loss or 0)

    submitted_at = row.get("submitted_at")
    submitted_str = submitted_at.isoformat() if hasattr(submitted_at, "isoformat") else (str(submitted_at) if submitted_at else None)

    tid = int(row["fraud_type_id"])
    return {
        "report_id": int(row["report_id"]),
        "user_id": int(row["user_id"]),
        "fraud_type_id": tid,
        "type_name": (type_map or {}).get(tid) or row.get("type_name") or f"Category #{tid}",
        "staff_id": int(row["staff_id"]) if row.get("staff_id") is not None else None,
        "report_title": str(row.get("report_title") or ""),
        "incident_description": row.get("incident_description") or "",
        "incident_date": inc_date_str,
        "loss_amount": round(loss_val, 2),
        "report_status": str(row.get("report_status") or "Pending"),
        "request_type": row.get("request_type"),
        "submitted_at": submitted_str,
        "suspicious_type": row.get("suspicious_type"),
        "suspicious_value": row.get("suspicious_value"),
    }


def _map_mysql_error(error: Exception) -> HTTPException:
    msg = str(error)
    logger.warning("MySQL Module 2 error: %s", type(error).__name__)
    code = error.args[0] if getattr(error, "args", None) else None

    if code == 1062 or "Duplicate entry" in msg:
        return HTTPException(status_code=409, detail="A record with this unique value already exists.")
    if code == 1451 or "Cannot delete or update a parent row" in msg:
        return HTTPException(
            status_code=409,
            detail="Cannot delete this fraud category because existing fraud reports reference it.",
        )
    if code == 1452 or "Cannot add or update a child row" in msg:
        return HTTPException(status_code=400, detail="Selected fraud category does not exist.")
    if code in (2003, 2005, 2006, 2013):
        return HTTPException(
            status_code=503,
            detail="MySQL fraud reporting database is currently unavailable.",
        )
    return HTTPException(status_code=500, detail="A database error occurred while processing the request.")


# ==========================================================
# ORIGINAL LIVE MYSQL QUERIES (preserved from Adlina's Module 2)
# ==========================================================

def _live_get_all_types() -> list[dict[str, Any]]:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM fraud_type ORDER BY fraud_type_id")
            return list(cursor.fetchall())
    finally:
        conn.close()


def _live_get_type(fraud_type_id: int) -> dict[str, Any] | None:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM fraud_type WHERE fraud_type_id = %s",
                (fraud_type_id,),
            )
            return cursor.fetchone()
    finally:
        conn.close()


def _live_create_type(data: dict[str, Any]) -> int:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO fraud_type (type_name, description) VALUES (%s, %s)",
                (data["type_name"], data.get("description")),
            )
            tid = cursor.lastrowid
        conn.commit()
        return int(tid)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _live_update_type(fraud_type_id: int, data: dict[str, Any]) -> int:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE fraud_type
                SET type_name = %s,
                    description = %s
                WHERE fraud_type_id = %s
                """,
                (data["type_name"], data.get("description"), fraud_type_id),
            )
            affected = cursor.rowcount
        conn.commit()
        return affected
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _live_delete_type(fraud_type_id: int) -> int:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM fraud_type WHERE fraud_type_id = %s",
                (fraud_type_id,),
            )
            affected = cursor.rowcount
        conn.commit()
        return affected
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _live_get_all_reports() -> list[dict[str, Any]]:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM fraud_report ORDER BY report_id DESC")
            return list(cursor.fetchall())
    finally:
        conn.close()


def _live_get_report(report_id: int) -> dict[str, Any] | None:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM fraud_report WHERE report_id = %s",
                (report_id,),
            )
            return cursor.fetchone()
    finally:
        conn.close()


def _live_create_report(data: dict[str, Any]) -> int:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO fraud_report (
                    user_id,
                    fraud_type_id,
                    staff_id,
                    report_title,
                    incident_description,
                    incident_date,
                    loss_amount,
                    report_status,
                    request_type,
                    suspicious_type,
                    suspicious_value
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    data["user_id"],
                    data["fraud_type_id"],
                    data.get("staff_id"),
                    data["report_title"],
                    data.get("incident_description"),
                    data.get("incident_date"),
                    data.get("loss_amount", Decimal("0.00")),
                    data.get("report_status", "Pending"),
                    data.get("request_type"),
                    data.get("suspicious_type"),
                    data.get("suspicious_value"),
                ),
            )
            rid = cursor.lastrowid
        conn.commit()
        return int(rid)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _live_update_report(report_id: int, data: dict[str, Any]) -> int:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE fraud_report
                SET
                    user_id = %s,
                    fraud_type_id = %s,
                    staff_id = %s,
                    report_title = %s,
                    incident_description = %s,
                    incident_date = %s,
                    loss_amount = %s,
                    report_status = %s,
                    request_type = %s,
                    suspicious_type = %s,
                    suspicious_value = %s
                WHERE report_id = %s
                """,
                (
                    data["user_id"],
                    data["fraud_type_id"],
                    data.get("staff_id"),
                    data["report_title"],
                    data.get("incident_description"),
                    data.get("incident_date"),
                    data.get("loss_amount", Decimal("0.00")),
                    data.get("report_status", "Pending"),
                    data.get("request_type"),
                    data.get("suspicious_type"),
                    data.get("suspicious_value"),
                    report_id,
                ),
            )
            affected = cursor.rowcount
        conn.commit()
        return affected
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _live_delete_report(report_id: int) -> int:
    conn = get_mysql_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM fraud_report WHERE report_id = %s",
                (report_id,),
            )
            affected = cursor.rowcount
        conn.commit()
        return affected
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ==========================================================
# PUBLIC ADAPTER METHODS: FRAUD TYPES
# ==========================================================

def list_fraud_types(search: str | None = None) -> dict[str, Any]:
    mode = get_data_mode()
    data_source = "demo"
    mode_note: str | None = (
        "DEMO MODE: Displaying fictional Malaysian fraud categories. "
        "Original MySQL queries are preserved for live mode."
    )

    if mode in ("live", "auto"):
        try:
            raw_types = _live_get_all_types()
            raw_reports = _live_get_all_reports()
            data_source = "live"
            mode_note = None
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)
            raw_types = copy.deepcopy(_demo_types_state)
            raw_reports = copy.deepcopy(_demo_reports_state)
            mode_note = f"DEMO MODE: MySQL unavailable ({type(err).__name__}); using sample fraud categories."
    else:
        raw_types = copy.deepcopy(_demo_types_state)
        raw_reports = copy.deepcopy(_demo_reports_state)

    count_map: dict[int, int] = {}
    for rep in raw_reports:
        tid = int(rep["fraud_type_id"])
        count_map[tid] = count_map.get(tid, 0) + 1

    keyword = (search or "").strip().lower()
    records = []
    for t in raw_types:
        name = str(t.get("type_name") or "")
        desc = str(t.get("description") or "")
        if keyword and keyword not in name.lower() and keyword not in desc.lower():
            continue
        tid = int(t["fraud_type_id"])
        records.append({
            "fraud_type_id": tid,
            "type_name": name,
            "description": desc,
            "report_count": count_map.get(tid, 0),
        })

    return {
        "fraud_types": records,
        "total_records": len(records),
        "data_source": data_source,
        "mode_note": mode_note,
    }


def create_fraud_type_record(data: dict[str, Any]) -> dict[str, Any]:
    mode = get_data_mode()
    if mode == "live":
        try:
            tid = _live_create_type(data)
            return {"message": "Fraud category created successfully.", "fraud_type_id": tid, "data_source": "live"}
        except Exception as err:
            raise _map_mysql_error(err)

    if mode == "auto":
        try:
            tid = _live_create_type(data)
            return {"message": "Fraud category created successfully.", "fraud_type_id": tid, "data_source": "live"}
        except Exception as err:
            code = err.args[0] if getattr(err, "args", None) else None
            if code in (1062, 1451, 1452):
                raise _map_mysql_error(err)

    if any(t["type_name"].lower() == data["type_name"].lower() for t in _demo_types_state):
        raise HTTPException(status_code=409, detail="A fraud category with this name already exists.")

    new_id = max((int(t["fraud_type_id"]) for t in _demo_types_state), default=0) + 1
    record = {
        "fraud_type_id": new_id,
        "type_name": data["type_name"],
        "description": data.get("description") or "",
    }
    _demo_types_state.append(record)
    return {
        "message": "Demo fraud category created in memory (not saved to MySQL).",
        "fraud_type_id": new_id,
        "record": {**record, "report_count": 0},
        "data_source": "demo",
    }


def update_fraud_type_record(fraud_type_id: int, data: dict[str, Any]) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            existing = _live_get_type(fraud_type_id)
            if not existing:
                raise HTTPException(status_code=404, detail="Fraud category not found.")
            merged = {
                "type_name": data.get("type_name") or existing["type_name"],
                "description": data["description"] if "description" in data else existing.get("description"),
            }
            _live_update_type(fraud_type_id, merged)
            return {"message": "Fraud category updated successfully.", "data_source": "live"}
        except HTTPException:
            raise
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)
            code = err.args[0] if getattr(err, "args", None) else None
            if code in (1062, 1451, 1452):
                raise _map_mysql_error(err)

    target = next((t for t in _demo_types_state if int(t["fraud_type_id"]) == int(fraud_type_id)), None)
    if not target:
        raise HTTPException(status_code=404, detail="Fraud category not found.")

    new_name = data.get("type_name", target["type_name"])
    if any(
        int(t["fraud_type_id"]) != int(fraud_type_id) and t["type_name"].lower() == new_name.lower()
        for t in _demo_types_state
    ):
        raise HTTPException(status_code=409, detail="A fraud category with this name already exists.")

    target["type_name"] = new_name
    if "description" in data:
        target["description"] = data["description"] or ""
    return {
        "message": "Demo fraud category updated in memory (not saved to MySQL).",
        "record": copy.deepcopy(target),
        "data_source": "demo",
    }


def delete_fraud_type_record(fraud_type_id: int) -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            affected = _live_delete_type(fraud_type_id)
            if affected == 0:
                raise HTTPException(status_code=404, detail="Fraud category not found.")
            return {"message": "Fraud category deleted successfully.", "data_source": "live"}
        except HTTPException:
            raise
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)
            code = err.args[0] if getattr(err, "args", None) else None
            if code == 1451:
                raise _map_mysql_error(err)

    idx = next((i for i, t in enumerate(_demo_types_state) if int(t["fraud_type_id"]) == int(fraud_type_id)), None)
    if idx is None:
        raise HTTPException(status_code=404, detail="Fraud category not found.")

    if any(int(r["fraud_type_id"]) == int(fraud_type_id) for r in _demo_reports_state):
        raise HTTPException(
            status_code=409,
            detail="Cannot delete this fraud category because existing fraud reports reference it.",
        )

    _demo_types_state.pop(idx)
    return {
        "message": "Demo fraud category deleted from memory (not saved to MySQL).",
        "data_source": "demo",
    }


# ==========================================================
# PUBLIC ADAPTER METHODS: FRAUD REPORTS
# ==========================================================

def list_fraud_reports(
    search: str | None = None,
    fraud_type_id: int | None = None,
    status: str | None = None,
    owner_user_id: int | None = None,
) -> dict[str, Any]:
    mode = get_data_mode()
    data_source = "demo"
    mode_note: str | None = (
        "DEMO MODE: Displaying fictional Malaysian fraud reports. "
        "Original MySQL queries are preserved for live mode."
    )

    if mode in ("live", "auto"):
        try:
            raw_reports = _live_get_all_reports()
            raw_types = _live_get_all_types()
            data_source = "live"
            mode_note = None
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)
            raw_reports = copy.deepcopy(_demo_reports_state)
            raw_types = copy.deepcopy(_demo_types_state)
            mode_note = f"DEMO MODE: MySQL unavailable ({type(err).__name__}); using sample fraud reports."
    else:
        raw_reports = copy.deepcopy(_demo_reports_state)
        raw_types = copy.deepcopy(_demo_types_state)

    type_map = {int(t["fraud_type_id"]): str(t["type_name"]) for t in raw_types}
    keyword = (search or "").strip().lower()
    status_filter = (status or "").strip().lower()

    records = []
    for raw in raw_reports:
        if owner_user_id is not None and int(raw["user_id"]) != int(owner_user_id):
            continue
        item = _serialize_report(raw, type_map)
        if fraud_type_id is not None and item["fraud_type_id"] != int(fraud_type_id):
            continue
        if status_filter and item["report_status"].lower() != status_filter:
            continue
        if keyword:
            haystack = " ".join([
                str(item["report_id"]),
                item["report_title"],
                item["incident_description"],
                item["type_name"],
                item["report_status"],
            ]).lower()
            if keyword not in haystack:
                continue
        records.append(item)

    total_loss = round(sum(r["loss_amount"] for r in records), 2)
    return {
        "fraud_reports": records,
        "total_records": len(records),
        "total_loss_amount": total_loss,
        "pending_count": sum(1 for r in records if r["report_status"] == "Pending"),
        "verified_count": sum(1 for r in records if r["report_status"] == "Verified"),
        "data_source": data_source,
        "mode_note": mode_note,
    }


def get_fraud_report_record(report_id: int) -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            row = _live_get_report(report_id)
            if not row:
                raise HTTPException(status_code=404, detail="Fraud report not found.")
            type_map = {int(t["fraud_type_id"]): str(t["type_name"]) for t in _live_get_all_types()}
            return {"report": _serialize_report(row, type_map), "data_source": "live"}
        except HTTPException:
            raise
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)

    row = next((r for r in _demo_reports_state if int(r["report_id"]) == int(report_id)), None)
    if not row:
        raise HTTPException(status_code=404, detail="Fraud report not found.")
    type_map = {int(t["fraud_type_id"]): str(t["type_name"]) for t in _demo_types_state}
    return {"report": _serialize_report(row, type_map), "data_source": "demo"}


def create_fraud_report_record(data: dict[str, Any]) -> dict[str, Any]:
    mode = get_data_mode()
    if mode == "live":
        try:
            rid = _live_create_report(data)
            return {"message": "Fraud report submitted successfully.", "report_id": rid, "data_source": "live"}
        except Exception as err:
            raise _map_mysql_error(err)

    if mode == "auto":
        try:
            rid = _live_create_report(data)
            return {"message": "Fraud report submitted successfully.", "report_id": rid, "data_source": "live"}
        except Exception as err:
            code = err.args[0] if getattr(err, "args", None) else None
            if code in (1062, 1451, 1452):
                raise _map_mysql_error(err)

    type_map = {int(t["fraud_type_id"]): str(t["type_name"]) for t in _demo_types_state}
    if int(data["fraud_type_id"]) not in type_map:
        raise HTTPException(status_code=400, detail="Selected fraud category does not exist.")

    # Basic duplicate submission guard (same user + same title + same date)
    inc_date_str = data["incident_date"].isoformat() if isinstance(data.get("incident_date"), date) else (data.get("incident_date") or date.today().isoformat())
    if any(
        int(r["user_id"]) == int(data["user_id"])
        and r["report_title"].strip().lower() == data["report_title"].strip().lower()
        and (r.get("incident_date") or "") == inc_date_str
        for r in _demo_reports_state
    ):
        raise HTTPException(
            status_code=409,
            detail="A matching fraud report with the same title and date already exists.",
        )

    new_id = max((int(r["report_id"]) for r in _demo_reports_state), default=100) + 1
    raw = {
        "report_id": new_id,
        "user_id": int(data["user_id"]),
        "fraud_type_id": int(data["fraud_type_id"]),
        "staff_id": int(data["staff_id"]) if data.get("staff_id") is not None else None,
        "report_title": data["report_title"].strip(),
        "incident_description": data.get("incident_description") or "",
        "incident_date": inc_date_str,
        "loss_amount": float(data.get("loss_amount") or 0),
        "report_status": data.get("report_status", "Pending"),
    }
    _demo_reports_state.insert(0, raw)
    return {
        "message": "Demo fraud report submitted in memory (not saved to MySQL).",
        "report_id": new_id,
        "record": _serialize_report(raw, type_map),
        "data_source": "demo",
    }


def update_fraud_report_record(report_id: int, data: dict[str, Any]) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            existing = _live_get_report(report_id)
            if not existing:
                raise HTTPException(status_code=404, detail="Fraud report not found.")
            merged = {
                "user_id": existing["user_id"],
                "fraud_type_id": data.get("fraud_type_id", existing["fraud_type_id"]),
                "staff_id": data["staff_id"] if "staff_id" in data else existing.get("staff_id"),
                "report_title": data.get("report_title", existing["report_title"]),
                "incident_description": (
                    data["incident_description"]
                    if "incident_description" in data
                    else existing.get("incident_description")
                ),
                "incident_date": data["incident_date"] if "incident_date" in data else existing.get("incident_date"),
                "loss_amount": data.get("loss_amount", existing.get("loss_amount", Decimal("0.00"))),
                "report_status": data.get("report_status", existing.get("report_status", "Pending")),
                "request_type": data["request_type"] if "request_type" in data else existing.get("request_type"),
                "suspicious_type": data["suspicious_type"] if "suspicious_type" in data else existing.get("suspicious_type"),
                "suspicious_value": data["suspicious_value"] if "suspicious_value" in data else existing.get("suspicious_value"),
            }
            _live_update_report(report_id, merged)
            return {"message": "Fraud report updated successfully.", "data_source": "live"}
        except HTTPException:
            raise
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)
            code = err.args[0] if getattr(err, "args", None) else None
            if code in (1062, 1451, 1452):
                raise _map_mysql_error(err)

    target = next((r for r in _demo_reports_state if int(r["report_id"]) == int(report_id)), None)
    if not target:
        raise HTTPException(status_code=404, detail="Fraud report not found.")

    type_map = {int(t["fraud_type_id"]): str(t["type_name"]) for t in _demo_types_state}
    if "fraud_type_id" in data and int(data["fraud_type_id"]) not in type_map:
        raise HTTPException(status_code=400, detail="Selected fraud category does not exist.")

    for field in ("fraud_type_id", "staff_id", "report_title", "incident_description", "report_status"):
        if field in data:
            target[field] = data[field]
    if "loss_amount" in data and data["loss_amount"] is not None:
        target["loss_amount"] = float(data["loss_amount"])
    if "incident_date" in data:
        inc = data["incident_date"]
        target["incident_date"] = inc.isoformat() if isinstance(inc, date) else inc

    return {
        "message": "Demo fraud report updated in memory (not saved to MySQL).",
        "record": _serialize_report(target, type_map),
        "data_source": "demo",
    }


def delete_fraud_report_record(report_id: int) -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            affected = _live_delete_report(report_id)
            if affected == 0:
                raise HTTPException(status_code=404, detail="Fraud report not found.")
            return {"message": "Fraud report deleted successfully.", "data_source": "live"}
        except HTTPException:
            raise
        except Exception as err:
            if mode == "live":
                raise _map_mysql_error(err)

    idx = next((i for i, r in enumerate(_demo_reports_state) if int(r["report_id"]) == int(report_id)), None)
    if idx is None:
        raise HTTPException(status_code=404, detail="Fraud report not found.")
    _demo_reports_state.pop(idx)
    return {
        "message": "Demo fraud report deleted from memory (not saved to MySQL).",
        "data_source": "demo",
    }
