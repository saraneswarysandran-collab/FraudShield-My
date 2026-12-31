import copy
import logging
import os
from datetime import date, datetime
from typing import Any

from fastapi import HTTPException

from backend.database.sqlserver import get_connection as get_sqlserver_connection

logger = logging.getLogger("fraudshield.module3")


def _map_sqlserver_error(error: Exception, deleting: bool = False) -> HTTPException:
    """Convert pyodbc/SQL Server exceptions into safe, accurate HTTP responses."""
    msg = str(error)
    logger.warning("SQL Server Module 3 error: %s", type(error).__name__)
    if "547" in msg or "REFERENCE constraint" in msg or "FOREIGN KEY constraint" in msg:
        if deleting:
            return HTTPException(
                status_code=409,
                detail="Cannot delete this record because related investigation records exist.",
            )
        return HTTPException(
            status_code=400,
            detail="Referenced case or investigator record does not exist.",
        )
    if "2627" in msg or "2601" in msg or "UNIQUE KEY" in msg or "duplicate key" in msg.lower():
        return HTTPException(
            status_code=409,
            detail="A record with this unique value already exists.",
        )
    if "08001" in msg or "08S01" in msg or "HYT00" in msg or "Login timeout" in msg:
        return HTTPException(
            status_code=503,
            detail="SQL Server database is currently unavailable.",
        )
    return HTTPException(
        status_code=500,
        detail="A SQL Server error occurred while processing the request.",
    )

# ==========================================================
# SYU'S ORIGINAL DEMONSTRATION DATA (preserved from Module3)
# ==========================================================

DEMO_CASES: list[dict[str, Any]] = [
    {
        "CASE_ID": "FC001",
        "CASE_TITLE": "Online Shopping Fraud Investigation",
        "REPORT_ID": "FR001",
        "DATE_OPENED": "16/12/2026",
        "INVESTIGATOR": "Investigator A",
        "INVESTIGATOR_ID": "INV001",
        "DEPARTMENT": "Fraud Investigation",
        "ASSIGNMENT_DATE": "17/12/2026",
        "STATUS": "Under Investigation",
        "PRIORITY": "High",
        "LAST_UPDATED": "17/12/2026",
        "DESCRIPTION": (
            "Investigation into an online shopping scam involving payment "
            "for goods that were never delivered."
        ),
        "PROGRESS": "In Progress",
        "LATEST_UPDATE": "Initial evidence review completed.",
    },
    {
        "CASE_ID": "FC002",
        "CASE_TITLE": "Suspicious Job Recruitment Scheme",
        "REPORT_ID": "FR002",
        "DATE_OPENED": "15/12/2026",
        "INVESTIGATOR": "Investigator B",
        "INVESTIGATOR_ID": "INV002",
        "DEPARTMENT": "Fraud Investigation",
        "ASSIGNMENT_DATE": "16/12/2026",
        "STATUS": "Open",
        "PRIORITY": "Normal",
        "LAST_UPDATED": "16/12/2026",
        "DESCRIPTION": (
            "Investigation into a suspected job recruitment scam requesting "
            "registration payments."
        ),
        "PROGRESS": "Not Started",
        "LATEST_UPDATE": "Case awaiting investigator review.",
    },
    {
        "CASE_ID": "FC003",
        "CASE_TITLE": "Online Investment Fraud",
        "REPORT_ID": "FR003",
        "DATE_OPENED": "12/12/2026",
        "INVESTIGATOR": "Investigator C",
        "INVESTIGATOR_ID": "INV003",
        "DEPARTMENT": "Fraud Investigation",
        "ASSIGNMENT_DATE": "13/12/2026",
        "STATUS": "Closed",
        "PRIORITY": "High",
        "LAST_UPDATED": "16/12/2026",
        "DESCRIPTION": "Investigation into a fraudulent investment opportunity.",
        "PROGRESS": "Completed",
        "LATEST_UPDATE": "Investigation completed and case closed.",
    },
]

DEMO_INVESTIGATORS: list[dict[str, Any]] = [
    {
        "InvestigatorID": "INV001",
        "investigatorName": "Investigator A",
        "email": "inv.a@fraudshield.example.my",
        "position": "Senior Investigator",
        "department": "Fraud Investigation",
    },
    {
        "InvestigatorID": "INV002",
        "investigatorName": "Investigator B",
        "email": "inv.b@fraudshield.example.my",
        "position": "Fraud Investigator",
        "department": "Fraud Investigation",
    },
    {
        "InvestigatorID": "INV003",
        "investigatorName": "Investigator C",
        "email": "inv.c@fraudshield.example.my",
        "position": "Case Analyst",
        "department": "Fraud Investigation",
    },
]

DEMO_ACTIVITIES: list[dict[str, Any]] = [
    {
        "ACTIVITY_ID": "IA001",
        "CASE_ID": "FC001",
        "ACTIVITY_DESCRIPTION": "Initial evidence review",
        "INVESTIGATOR": "Investigator A",
        "ACTIVITY_DATE": "16/12/2026",
        "STATUS": "Completed",
    },
    {
        "ACTIVITY_ID": "IA002",
        "CASE_ID": "FC001",
        "ACTIVITY_DESCRIPTION": "Contacted reporting user",
        "INVESTIGATOR": "Investigator A",
        "ACTIVITY_DATE": "17/12/2026",
        "STATUS": "In Progress",
    },
    {
        "ACTIVITY_ID": "IA003",
        "CASE_ID": "FC002",
        "ACTIVITY_DESCRIPTION": "Review suspicious recruitment details",
        "INVESTIGATOR": "Investigator B",
        "ACTIVITY_DATE": "16/12/2026",
        "STATUS": "Pending",
    },
    {
        "ACTIVITY_ID": "IA004",
        "CASE_ID": "FC003",
        "ACTIVITY_DESCRIPTION": "Final investigation report completed",
        "INVESTIGATOR": "Investigator C",
        "ACTIVITY_DATE": "16/12/2026",
        "STATUS": "Completed",
    },
]

# In-memory working copies for demo interactions (never touches SQL Server)
_demo_cases_state = copy.deepcopy(DEMO_CASES)
_demo_activities_state = copy.deepcopy(DEMO_ACTIVITIES)


def get_data_mode() -> str:
    mode = os.getenv("MODULE3_DATA_MODE", "demo").strip().lower()
    return mode if mode in ("demo", "auto", "live") else "demo"


# ==========================================================
# ORIGINAL LIVE SQL SERVER QUERIES (preserved for later use)
# ==========================================================

def _live_get_all_cases() -> list[dict[str, Any]]:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT
                fc.CaseID,
                fc.ReportID,
                fc.InvestigatorID,
                fc.StaffID,
                fc.caseTitle,
                fc.caseDescription,
                fc.caseStatus,
                fc.investigationStartDate,
                fc.investigationEndDate,
                i.investigatorName
            FROM FRAUD_CASE fc
            LEFT JOIN INVESTIGATOR i
                ON fc.InvestigatorID = i.InvestigatorID
            ORDER BY fc.CaseID
        """)
        columns = [column[0] for column in cursor.description]
        rows = [dict(zip(columns, row)) for row in cursor.fetchall()]
        return [
            {
                **row,
                "CASE_ID": str(row.get("CaseID")),
                "CASE_TITLE": row.get("caseTitle"),
                "REPORT_ID": row.get("ReportID"),
                "DATE_OPENED": str(row.get("investigationStartDate") or "-"),
                "INVESTIGATOR": row.get("investigatorName") or "Unassigned",
                "INVESTIGATOR_ID": row.get("InvestigatorID"),
                "STATUS": row.get("caseStatus") or "Unknown",
                "DESCRIPTION": row.get("caseDescription") or "",
            }
            for row in rows
        ]
    except Exception as err:
        raise _map_sqlserver_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _live_get_case_by_id(case_id: str) -> dict[str, Any] | None:
    try:
        numeric_id = int(case_id)
    except (ValueError, TypeError):
        return None
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT
                fc.CaseID,
                fc.ReportID,
                fc.InvestigatorID,
                fc.StaffID,
                fc.caseTitle,
                fc.caseDescription,
                fc.caseStatus,
                fc.investigationStartDate,
                fc.investigationEndDate,
                i.investigatorName
            FROM FRAUD_CASE fc
            LEFT JOIN INVESTIGATOR i
                ON fc.InvestigatorID = i.InvestigatorID
            WHERE fc.CaseID = ?
        """, (numeric_id,))
        row = cursor.fetchone()
        if not row:
            return None
        columns = [column[0] for column in cursor.description]
        data = dict(zip(columns, row))
        return {
            **data,
            "CASE_ID": str(data.get("CaseID")),
            "CASE_TITLE": data.get("caseTitle"),
            "REPORT_ID": data.get("ReportID"),
            "DATE_OPENED": str(data.get("investigationStartDate") or "-"),
            "INVESTIGATOR": data.get("investigatorName") or "Unassigned",
            "INVESTIGATOR_ID": data.get("InvestigatorID"),
            "STATUS": data.get("caseStatus") or "Unknown",
            "DESCRIPTION": data.get("caseDescription") or "",
        }
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _live_get_all_investigators() -> list[dict[str, Any]]:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM INVESTIGATOR ORDER BY InvestigatorID")
        columns = [column[0] for column in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
    except Exception as err:
        raise _map_sqlserver_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _live_get_all_progress() -> list[dict[str, Any]]:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT
                ip.ProgressID,
                ip.CaseID,
                ip.progressDescription,
                ip.progressDate,
                ip.progressStatus,
                i.investigatorName
            FROM INVESTIGATION_PROGRESS ip
            LEFT JOIN FRAUD_CASE fc
                ON ip.CaseID = fc.CaseID
            LEFT JOIN INVESTIGATOR i
                ON fc.InvestigatorID = i.InvestigatorID
            ORDER BY ip.ProgressID
        """)
        columns = [column[0] for column in cursor.description]
        rows = [dict(zip(columns, row)) for row in cursor.fetchall()]
        result = []
        for item in rows:
            act_date = item.get("progressDate")
            date_str = act_date.strftime("%d/%m/%Y") if hasattr(act_date, "strftime") else str(act_date or "-")
            result.append({
                "ACTIVITY_ID": str(item.get("ProgressID")),
                "CASE_ID": str(item.get("CaseID")),
                "ACTIVITY_DESCRIPTION": item.get("progressDescription"),
                "INVESTIGATOR": item.get("investigatorName") or "Unassigned",
                "ACTIVITY_DATE": date_str,
                "STATUS": item.get("progressStatus") or "Pending",
            })
        return result
    except Exception as err:
        raise _map_sqlserver_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def _live_create_case(data: dict[str, Any]) -> dict[str, Any]:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO FRAUD_CASE (
                ReportID,
                InvestigatorID,
                StaffID,
                caseTitle,
                caseDescription,
                caseStatus,
                investigationStartDate,
                investigationEndDate
            )
            OUTPUT INSERTED.CaseID
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["ReportID"],
            data["InvestigatorID"],
            data["StaffID"],
            data["caseTitle"],
            data.get("caseDescription"),
            data.get("caseStatus", "Open"),
            data.get("investigationStartDate"),
            data.get("investigationEndDate"),
        ))

        case_id = cursor.fetchone()[0]
        conn.commit()

        return {
            "CaseID": case_id,
            "message": "Case created successfully"
        }

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

# ==========================================================
# PUBLIC ADAPTER METHODS (Demo / Auto / Live)
# ==========================================================

def get_cases_payload() -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            cases = _live_get_all_cases()
            return {"cases": cases, "data_source": "live", "mode_note": None}
        except Exception as err:
            if mode == "live":
                raise
            note = f"SQL Server unavailable ({type(err).__name__}); showing sample demo data."
            return {"cases": copy.deepcopy(_demo_cases_state), "data_source": "demo", "mode_note": note}
    return {
        "cases": copy.deepcopy(_demo_cases_state),
        "data_source": "demo",
        "mode_note": "Showing Syu's sample case data. SQL Server live queries are preserved for later integration.",
    }


def get_case_detail_payload(case_id: str) -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            case = _live_get_case_by_id(case_id)
            return {"case": case, "data_source": "live", "mode_note": None}
        except Exception as err:
            if mode == "live":
                raise
            note = f"SQL Server unavailable ({type(err).__name__}); showing sample demo data."
            match = next((copy.deepcopy(c) for c in _demo_cases_state if str(c["CASE_ID"]) == str(case_id)), None)
            return {"case": match, "data_source": "demo", "mode_note": note}
    match = next((copy.deepcopy(c) for c in _demo_cases_state if str(c["CASE_ID"]) == str(case_id)), None)
    return {
        "case": match,
        "data_source": "demo",
        "mode_note": "Showing Syu's sample case details. SQL Server live queries are preserved for later integration.",
    }


def get_investigators_payload() -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            investigators = _live_get_all_investigators()
            return {"investigators": investigators, "data_source": "live", "mode_note": None}
        except Exception as err:
            if mode == "live":
                raise
            return {
                "investigators": copy.deepcopy(DEMO_INVESTIGATORS),
                "data_source": "demo",
                "mode_note": f"SQL Server unavailable ({type(err).__name__}); showing sample investigators.",
            }
    return {
        "investigators": copy.deepcopy(DEMO_INVESTIGATORS),
        "data_source": "demo",
        "mode_note": "Showing sample investigators (DEMO MODE).",
    }


def get_progress_payload() -> dict[str, Any]:
    mode = get_data_mode()
    if mode in ("live", "auto"):
        try:
            activities = _live_get_all_progress()
            return {"activities": activities, "data_source": "live", "mode_note": None}
        except Exception as err:
            if mode == "live":
                raise
            return {
                "activities": copy.deepcopy(_demo_activities_state),
                "data_source": "demo",
                "mode_note": f"SQL Server unavailable ({type(err).__name__}); showing sample activities.",
            }
    return {
        "activities": copy.deepcopy(_demo_activities_state),
        "data_source": "demo",
        "mode_note": "Showing Syu's sample investigation activities. SQL Server live queries are preserved for later integration.",
    }


def create_case_payload(data: dict[str, Any]) -> dict[str, Any]:
    mode = get_data_mode()
    if mode == "live":
        result = _live_create_case(data)
        return {**result, "data_source": "live"}

    if mode == "auto":
        try:
            result = _live_create_case(data)
            return {**result, "data_source": "live"}
        except Exception:
            pass

    next_num = len(_demo_cases_state) + 1
    case_id = f"FC{next_num:03d}"
    inv_lookup = {i["InvestigatorID"]: i for i in DEMO_INVESTIGATORS}
    inv = inv_lookup.get(str(data.get("InvestigatorID", "")), {})
    start_val = data.get("investigationStartDate") or date.today().isoformat()
    try:
        date_opened = datetime.fromisoformat(start_val).strftime("%d/%m/%Y")
    except ValueError:
        date_opened = str(start_val)

    record = {
        "CASE_ID": case_id,
        "CASE_TITLE": str(data.get("caseTitle", "")).strip(),
        "REPORT_ID": str(data.get("ReportID", "")).strip(),
        "DATE_OPENED": date_opened,
        "INVESTIGATOR": inv.get("investigatorName", "Investigator A"),
        "INVESTIGATOR_ID": str(data.get("InvestigatorID", "INV001")),
        "DEPARTMENT": inv.get("department", "Fraud Investigation"),
        "ASSIGNMENT_DATE": date_opened,
        "STATUS": data.get("caseStatus", "Open"),
        "PRIORITY": "Normal",
        "LAST_UPDATED": date_opened,
        "DESCRIPTION": data.get("caseDescription") or "Created in temporary DEMO MODE.",
        "PROGRESS": "Not Started",
        "LATEST_UPDATE": "Case registered in DEMO MODE (not saved to SQL Server).",
    }
    _demo_cases_state.insert(0, record)
    return {
        "CaseID": case_id,
        "message": "Demo case created in memory (not saved to SQL Server).",
        "data_source": "demo",
        "record": record,
    }


ALLOWED_CASE_STATUSES = ("Open", "Under Investigation", "Closed")


def _live_update_case_status(case_id: str, new_status: str) -> bool:
    try:
        numeric_id = int(case_id)
    except (ValueError, TypeError):
        return False
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE FRAUD_CASE SET caseStatus = ? WHERE CaseID = ?",
            (new_status, numeric_id),
        )
        updated = cursor.rowcount > 0
        conn.commit()
        return updated
    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def update_case_status_payload(case_id: str, new_status: str) -> dict[str, Any]:
    cleaned = (new_status or "").strip()
    if cleaned not in ALLOWED_CASE_STATUSES:
        raise ValueError(f"Invalid case status. Allowed values: {', '.join(ALLOWED_CASE_STATUSES)}.")

    mode = get_data_mode()
    if mode == "live":
        updated = _live_update_case_status(case_id, cleaned)
        return {"updated": updated, "status": cleaned, "data_source": "live"}

    if mode == "auto":
        try:
            updated = _live_update_case_status(case_id, cleaned)
            return {"updated": updated, "status": cleaned, "data_source": "live"}
        except Exception:
            pass

    for item in _demo_cases_state:
        if str(item["CASE_ID"]) == str(case_id):
            item["STATUS"] = cleaned
            item["LAST_UPDATED"] = date.today().strftime("%d/%m/%Y")
            item["LATEST_UPDATE"] = f"Status updated to '{cleaned}' in DEMO MODE (in-memory only)."
            if cleaned == "Closed":
                item["PROGRESS"] = "Completed"
            elif cleaned == "Under Investigation":
                item["PROGRESS"] = "In Progress"
            return {
                "updated": True,
                "status": cleaned,
                "data_source": "demo",
                "message": "Demo case status updated in memory (not saved to SQL Server).",
            }
    return {"updated": False, "status": cleaned, "data_source": "demo"}

# ==========================================================
# FULL CASE CRUD - UPDATE AND DELETE
# ==========================================================

def _live_update_case(case_id: int, data: dict[str, Any]) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE FRAUD_CASE
            SET
                ReportID = ?,
                InvestigatorID = ?,
                StaffID = ?,
                caseTitle = ?,
                caseDescription = ?,
                caseStatus = ?,
                investigationStartDate = ?,
                investigationEndDate = ?
            WHERE CaseID = ?
        """, (
            data["ReportID"],
            data["InvestigatorID"],
            data["StaffID"],
            data["caseTitle"],
            data.get("caseDescription"),
            data["caseStatus"],
            data.get("investigationStartDate"),
            data.get("investigationEndDate"),
            case_id,
        ))

        updated = cursor.rowcount > 0
        conn.commit()
        return updated

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def update_case_payload(
    case_id: int,
    data: dict[str, Any]
) -> dict[str, Any]:

    if data["caseStatus"] not in ALLOWED_CASE_STATUSES:
        raise ValueError("Invalid case status.")

    mode = get_data_mode()

    if mode != "live":
        raise RuntimeError(
            "Full case update requires live SQL Server mode."
        )

    updated = _live_update_case(case_id, data)

    return {
        "updated": updated,
        "CaseID": case_id,
        "data_source": "live",
    }


def _live_delete_case(case_id: int) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            DELETE FROM FRAUD_CASE
            WHERE CaseID = ?
        """, (case_id,))

        deleted = cursor.rowcount > 0
        conn.commit()
        return deleted

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err, deleting=True)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def delete_case_payload(case_id: int) -> dict[str, Any]:

    if get_data_mode() != "live":
        raise RuntimeError(
            "Case deletion requires live SQL Server mode."
        )

    try:
        deleted = _live_delete_case(case_id)
    except HTTPException:
        raise
    except Exception as err:
        raise _map_sqlserver_error(err, deleting=True)

    return {
        "deleted": deleted,
        "CaseID": case_id,
        "data_source": "live",
    }


# ==========================================================
# FULL INVESTIGATION PROGRESS CRUD - CREATE, UPDATE AND DELETE
# ==========================================================

def _live_create_progress(data: dict[str, Any]) -> dict[str, Any]:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO INVESTIGATION_PROGRESS (
                CaseID,
                progressDescription,
                progressDate,
                progressStatus
            )
            OUTPUT INSERTED.ProgressID
            VALUES (?, ?, ?, ?)
        """, (
            data["CaseID"],
            data["progressDescription"],
            data["progressDate"],
            data.get("progressStatus", "Pending"),
        ))

        progress_id = cursor.fetchone()[0]
        conn.commit()

        return {
            "ProgressID": progress_id,
            "message": "Investigation progress created successfully",
        }

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def create_progress_payload(data: dict[str, Any]) -> dict[str, Any]:
    if get_data_mode() != "live":
        raise RuntimeError(
            "Creating investigation progress requires live SQL Server mode."
        )

    result = _live_create_progress(data)

    return {
        **result,
        "data_source": "live",
    }


def _live_update_progress(progress_id: int, data: dict[str, Any]) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE INVESTIGATION_PROGRESS
            SET
                CaseID = ?,
                progressDescription = ?,
                progressDate = ?,
                progressStatus = ?
            WHERE ProgressID = ?
        """, (
            data["CaseID"],
            data["progressDescription"],
            data["progressDate"],
            data["progressStatus"],
            progress_id,
        ))

        updated = cursor.rowcount > 0
        conn.commit()
        return updated

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def update_progress_payload(
    progress_id: int,
    data: dict[str, Any]
) -> dict[str, Any]:

    if get_data_mode() != "live":
        raise RuntimeError(
            "Updating investigation progress requires live SQL Server mode."
        )

    updated = _live_update_progress(progress_id, data)

    return {
        "updated": updated,
        "ProgressID": progress_id,
        "data_source": "live",
    }


def _live_delete_progress(progress_id: int) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            DELETE FROM INVESTIGATION_PROGRESS
            WHERE ProgressID = ?
        """, (progress_id,))

        deleted = cursor.rowcount > 0
        conn.commit()
        return deleted

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err, deleting=True)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def delete_progress_payload(progress_id: int) -> dict[str, Any]:

    if get_data_mode() != "live":
        raise RuntimeError(
            "Deleting investigation progress requires live SQL Server mode."
        )

    deleted = _live_delete_progress(progress_id)

    return {
        "deleted": deleted,
        "ProgressID": progress_id,
        "data_source": "live",
    }


# ==========================================================
# FULL INVESTIGATOR CRUD - CREATE, UPDATE AND DELETE
# ==========================================================

def _live_create_investigator(data: dict[str, Any]) -> dict[str, Any]:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO INVESTIGATOR (
                investigatorName,
                email,
                position
            )
            OUTPUT INSERTED.InvestigatorID
            VALUES (?, ?, ?)
        """, (
            data["investigatorName"],
            data["email"],
            data["position"],
        ))

        investigator_id = cursor.fetchone()[0]
        conn.commit()

        return {
            "InvestigatorID": investigator_id,
            "message": "Investigator created successfully",
        }

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def create_investigator_payload(data: dict[str, Any]) -> dict[str, Any]:
    if get_data_mode() != "live":
        raise RuntimeError(
            "Creating investigators requires live SQL Server mode."
        )

    result = _live_create_investigator(data)

    return {
        **result,
        "data_source": "live",
    }


def _live_update_investigator(
    investigator_id: int,
    data: dict[str, Any],
) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE INVESTIGATOR
            SET
                investigatorName = ?,
                email = ?,
                position = ?
            WHERE InvestigatorID = ?
        """, (
            data["investigatorName"],
            data["email"],
            data["position"],
            investigator_id,
        ))

        updated = cursor.rowcount > 0
        conn.commit()
        return updated

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def update_investigator_payload(
    investigator_id: int,
    data: dict[str, Any],
) -> dict[str, Any]:

    if get_data_mode() != "live":
        raise RuntimeError(
            "Updating investigators requires live SQL Server mode."
        )

    updated = _live_update_investigator(investigator_id, data)

    return {
        "updated": updated,
        "InvestigatorID": investigator_id,
        "data_source": "live",
    }


def _live_delete_investigator(investigator_id: int) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            DELETE FROM INVESTIGATOR
            WHERE InvestigatorID = ?
        """, (investigator_id,))

        deleted = cursor.rowcount > 0
        conn.commit()
        return deleted

    except Exception as err:
        if conn:
            conn.rollback()
        raise _map_sqlserver_error(err, deleting=True)

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def delete_investigator_payload(
    investigator_id: int,
) -> dict[str, Any]:

    if get_data_mode() != "live":
        raise RuntimeError(
            "Deleting investigators requires live SQL Server mode."
        )

    try:
        deleted = _live_delete_investigator(investigator_id)
    except HTTPException:
        raise
    except Exception as err:
        raise _map_sqlserver_error(err, deleting=True)

    return {
        "deleted": deleted,
        "InvestigatorID": investigator_id,
        "data_source": "live",
    }


def get_investigator_by_id_payload(investigator_id: int) -> dict[str, Any] | None:
    if get_data_mode() != "live":
        return next(
            (copy.deepcopy(i) for i in DEMO_INVESTIGATORS if str(i["InvestigatorID"]) == str(investigator_id)),
            None,
        )
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM INVESTIGATOR WHERE InvestigatorID = ?", (int(investigator_id),))
        row = cursor.fetchone()
        if not row:
            return None
        cols = [c[0] for c in cursor.description]
        return dict(zip(cols, row))
    except Exception as err:
        raise _map_sqlserver_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def get_progress_by_id_payload(progress_id: int) -> dict[str, Any] | None:
    if get_data_mode() != "live":
        return next(
            (copy.deepcopy(a) for a in _demo_activities_state if str(a["ACTIVITY_ID"]) == str(progress_id)),
            None,
        )
    conn = None
    cursor = None
    try:
        conn = get_sqlserver_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT ip.ProgressID, ip.CaseID, ip.progressDescription, ip.progressDate, ip.progressStatus,
                   i.investigatorName
            FROM INVESTIGATION_PROGRESS ip
            LEFT JOIN FRAUD_CASE fc ON ip.CaseID = fc.CaseID
            LEFT JOIN INVESTIGATOR i ON fc.InvestigatorID = i.InvestigatorID
            WHERE ip.ProgressID = ?
        """, (int(progress_id),))
        row = cursor.fetchone()
        if not row:
            return None
        cols = [c[0] for c in cursor.description]
        return dict(zip(cols, row))
    except Exception as err:
        raise _map_sqlserver_error(err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()