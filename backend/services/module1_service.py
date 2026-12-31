from datetime import datetime
from typing import Any

from fastapi import HTTPException

from backend.auth.dependencies import ROLE_ADMIN, ROLE_USER
from backend.auth.security import hash_password
from backend.core.db_utils import oracle_cursor, serialize_row
from backend.services.auth_service import _check_cross_table_uniqueness
from backend.services.mysql_report_check import validate_report_id

USER_COLUMNS = [
    "USER_ID",
    "FULL_NAME",
    "USERNAME",
    "EMAIL",
    "PHONE_NUMBER",
    "ACCOUNT_STATUS",
    "CREATED_AT",
]

STAFF_COLUMNS = [
    "STAFF_ID",
    "FULL_NAME",
    "USERNAME",
    "EMAIL",
    "STAFF_ROLE",
    "DEPARTMENT",
    "POSITION",
]

VERIFICATION_COLUMNS = [
    "REQUEST_ID",
    "REPORT_ID",
    "STAFF_ID",
    "VERIFICATION_NOTES",
    "REQUEST_STATUS",
    "VERIFIED_DATE",
]

SUSPICIOUS_COLUMNS = [
    "SUSPICIOUS_ID",
    "REQUEST_ID",
    "SUSPICIOUS_TYPE",
    "SUSPICIOUS_VALUE",
    "VERIFICATION_STATUS",
    "RISK_LEVEL",
    "CURRENT_STATUS",
]


# ==========================================================
# DASHBOARD STATS (LIVE ORACLE COUNTS)
# ==========================================================

def get_dashboard_stats() -> dict[str, Any]:
    with oracle_cursor() as (_, cursor):
        cursor.execute("SELECT COUNT(*) FROM USER_ACCOUNT")
        total_users = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM USER_ACCOUNT WHERE ACCOUNT_STATUS = 'ACTIVE'")
        active_users = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM STAFF")
        total_staff = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM STAFF WHERE STAFF_ROLE = 'INVESTIGATOR'")
        investigators = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM STAFF WHERE STAFF_ROLE = 'ADMIN'")
        admins = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM VERIFICATION_REQUEST")
        total_requests = int(cursor.fetchone()[0])

        cursor.execute(
            "SELECT COUNT(*) FROM VERIFICATION_REQUEST WHERE REQUEST_STATUS IN ('PENDING', 'IN_REVIEW')"
        )
        pending_requests = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM SUSPICIOUS")
        total_suspicious = int(cursor.fetchone()[0])

        cursor.execute(
            "SELECT COUNT(*) FROM SUSPICIOUS WHERE VERIFICATION_STATUS = 'VERIFIED'"
        )
        verified_suspicious = int(cursor.fetchone()[0])

        cursor.execute(
            "SELECT COUNT(*) FROM SUSPICIOUS WHERE RISK_LEVEL IN ('HIGH', 'CRITICAL')"
        )
        high_risk_entities = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM EVIDENCE_TYPE")
        total_evidence_types = int(cursor.fetchone()[0])

        cursor.execute("SELECT COUNT(*) FROM EVIDENCE")
        total_evidence = int(cursor.fetchone()[0])

        cursor.execute(
            """
            SELECT SUSPICIOUS_TYPE, COUNT(*)
            FROM SUSPICIOUS
            GROUP BY SUSPICIOUS_TYPE
            ORDER BY COUNT(*) DESC
            """
        )
        type_breakdown = [
            {"type": row[0], "count": int(row[1])}
            for row in cursor.fetchall()
        ]

        return {
            "total_users": total_users,
            "active_users": active_users,
            "total_staff": total_staff,
            "investigators": investigators,
            "admins": admins,
            "total_requests": total_requests,
            "pending_requests": pending_requests,
            "total_suspicious": total_suspicious,
            "verified_suspicious": verified_suspicious,
            "high_risk_entities": high_risk_entities,
            "total_evidence_types": total_evidence_types,
            "total_evidence": total_evidence,
            "suspicious_by_type": type_breakdown,
        }


# ==========================================================
# USER MANAGEMENT
# ==========================================================

def list_users(
    search: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    clauses = []
    params: dict[str, Any] = {}

    if search and search.strip():
        clauses.append(
            "(LOWER(FULL_NAME) LIKE :q OR LOWER(NVL(USERNAME, '')) LIKE :q "
            "OR LOWER(EMAIL) LIKE :q OR LOWER(NVL(PHONE_NUMBER, '')) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    if status and status.strip():
        clauses.append("UPPER(ACCOUNT_STATUS) = :status")
        params["status"] = status.strip().upper()

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"SELECT {', '.join(USER_COLUMNS)} FROM USER_ACCOUNT {where_sql} ORDER BY USER_ID DESC",
            params,
        )
        records = [serialize_row(USER_COLUMNS, row) for row in cursor.fetchall()]

    return {
        "table": "USER_ACCOUNT",
        "total_records": len(records),
        "records": records,
    }


def get_user_by_id(user_id: int) -> dict[str, Any]:
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"SELECT {', '.join(USER_COLUMNS)} FROM USER_ACCOUNT WHERE USER_ID = :id",
            {"id": user_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        return serialize_row(USER_COLUMNS, row)


def create_user_admin(data: dict[str, Any]) -> dict[str, Any]:
    pw_hash = hash_password(data["password"])
    with oracle_cursor(commit=True) as (_, cursor):
        _check_cross_table_uniqueness(cursor, data["username"], str(data["email"]))
        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO USER_ACCOUNT
                (FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, PHONE_NUMBER, ACCOUNT_STATUS)
            VALUES
                (:full_name, :username, :email, :password_hash, :phone_number, :account_status)
            RETURNING USER_ID INTO :new_id
            """,
            {
                "full_name": data["full_name"],
                "username": data["username"],
                "email": str(data["email"]).lower(),
                "password_hash": pw_hash,
                "phone_number": data.get("phone_number"),
                "account_status": data.get("account_status", "ACTIVE"),
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])
    return {
        "message": "User account created successfully.",
        "record": get_user_by_id(new_id),
    }


def update_user_record(user_id: int, data: dict[str, Any]) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "SELECT USERNAME, EMAIL FROM USER_ACCOUNT WHERE USER_ID = :id",
            {"id": user_id},
        )
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="User not found.")

        new_uname = data.get("username", existing[0])
        new_email = str(data.get("email", existing[1])).lower()
        if new_uname:
            _check_cross_table_uniqueness(
                cursor, new_uname, new_email, exclude_table="USER_ACCOUNT", exclude_id=user_id
            )

        updates = []
        params: dict[str, Any] = {"record_id": user_id}

        mapping = {
            "full_name": "FULL_NAME",
            "username": "USERNAME",
            "email": "EMAIL",
            "phone_number": "PHONE_NUMBER",
            "account_status": "ACCOUNT_STATUS",
        }
        for key, col in mapping.items():
            if key in data:
                val = str(data[key]).lower() if key == "email" and data[key] is not None else data[key]
                updates.append(f"{col} = :{key}")
                params[key] = val

        if data.get("password"):
            updates.append("PASSWORD_HASH = :password_hash")
            params["password_hash"] = hash_password(data["password"])

        if not updates:
            raise HTTPException(status_code=400, detail="No valid fields provided for update.")

        cursor.execute(
            f"UPDATE USER_ACCOUNT SET {', '.join(updates)} WHERE USER_ID = :record_id",
            params,
        )

    return {
        "message": "User account updated successfully.",
        "record": get_user_by_id(user_id),
    }


def update_user_status(user_id: int, account_status: str) -> dict[str, Any]:
    return update_user_record(user_id, {"account_status": account_status})


def delete_user_record(user_id: int) -> dict[str, Any]:
    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute("DELETE FROM USER_ACCOUNT WHERE USER_ID = :id", {"id": user_id})
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="User not found.")
    return {"message": "User account deleted successfully.", "user_id": user_id}


# ==========================================================
# STAFF MANAGEMENT
# ==========================================================

def list_staff(
    search: str | None = None,
    role: str | None = None,
) -> dict[str, Any]:
    clauses = []
    params: dict[str, Any] = {}

    if search and search.strip():
        clauses.append(
            "(LOWER(FULL_NAME) LIKE :q OR LOWER(USERNAME) LIKE :q OR LOWER(EMAIL) LIKE :q "
            "OR LOWER(NVL(DEPARTMENT, '')) LIKE :q OR LOWER(NVL(POSITION, '')) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    if role and role.strip():
        clauses.append("UPPER(STAFF_ROLE) = :role")
        params["role"] = role.strip().upper()

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"SELECT {', '.join(STAFF_COLUMNS)} FROM STAFF {where_sql} ORDER BY STAFF_ID DESC",
            params,
        )
        records = [serialize_row(STAFF_COLUMNS, row) for row in cursor.fetchall()]

    return {
        "table": "STAFF",
        "total_records": len(records),
        "records": records,
    }


def get_staff_by_id(staff_id: int) -> dict[str, Any]:
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"SELECT {', '.join(STAFF_COLUMNS)} FROM STAFF WHERE STAFF_ID = :id",
            {"id": staff_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Staff record not found.")
        return serialize_row(STAFF_COLUMNS, row)


def create_staff_admin(data: dict[str, Any]) -> dict[str, Any]:
    pw_hash = hash_password(data["password"])
    with oracle_cursor(commit=True) as (_, cursor):
        _check_cross_table_uniqueness(cursor, data["username"], str(data["email"]))
        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO STAFF
                (FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, STAFF_ROLE, DEPARTMENT, POSITION)
            VALUES
                (:full_name, :username, :email, :password_hash, :staff_role, :department, :position)
            RETURNING STAFF_ID INTO :new_id
            """,
            {
                "full_name": data["full_name"],
                "username": data["username"],
                "email": str(data["email"]).lower(),
                "password_hash": pw_hash,
                "staff_role": data["staff_role"],
                "department": data.get("department"),
                "position": data.get("position"),
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])
    return {
        "message": "Staff record created successfully.",
        "record": get_staff_by_id(new_id),
    }


def update_staff_record(
    staff_id: int,
    data: dict[str, Any],
    acting_user: dict[str, Any],
) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "SELECT USERNAME, EMAIL, STAFF_ROLE FROM STAFF WHERE STAFF_ID = :id",
            {"id": staff_id},
        )
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Staff record not found.")

        old_uname, old_email, old_role = existing
        new_uname = data.get("username", old_uname)
        new_email = str(data.get("email", old_email)).lower()
        new_role = data.get("staff_role", old_role)

        # Prevent removing the last administrator account
        if old_role == ROLE_ADMIN and new_role != ROLE_ADMIN:
            cursor.execute("SELECT COUNT(*) FROM STAFF WHERE STAFF_ROLE = 'ADMIN'")
            admin_count = int(cursor.fetchone()[0])
            if admin_count <= 1:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot change the role of the last remaining administrator."
                )

        _check_cross_table_uniqueness(
            cursor, new_uname, new_email, exclude_table="STAFF", exclude_id=staff_id
        )

        updates = []
        params: dict[str, Any] = {"record_id": staff_id}
        mapping = {
            "full_name": "FULL_NAME",
            "username": "USERNAME",
            "email": "EMAIL",
            "staff_role": "STAFF_ROLE",
            "department": "DEPARTMENT",
            "position": "POSITION",
        }
        for key, col in mapping.items():
            if key in data:
                val = str(data[key]).lower() if key == "email" and data[key] is not None else data[key]
                updates.append(f"{col} = :{key}")
                params[key] = val

        if data.get("password"):
            updates.append("PASSWORD_HASH = :password_hash")
            params["password_hash"] = hash_password(data["password"])

        if not updates:
            raise HTTPException(status_code=400, detail="No valid fields provided for update.")

        cursor.execute(
            f"UPDATE STAFF SET {', '.join(updates)} WHERE STAFF_ID = :record_id",
            params,
        )

    return {
        "message": "Staff record updated successfully.",
        "record": get_staff_by_id(staff_id),
    }


def delete_staff_record(staff_id: int, acting_user: dict[str, Any]) -> dict[str, Any]:
    if acting_user["role"] == ROLE_ADMIN and acting_user["user_id"] == staff_id:
        raise HTTPException(
            status_code=400,
            detail="You cannot delete your own administrator account while signed in."
        )

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT STAFF_ROLE FROM STAFF WHERE STAFF_ID = :id", {"id": staff_id})
        existing = cursor.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Staff record not found.")

        if existing[0] == ROLE_ADMIN:
            cursor.execute("SELECT COUNT(*) FROM STAFF WHERE STAFF_ROLE = 'ADMIN'")
            if int(cursor.fetchone()[0]) <= 1:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot delete the last remaining administrator account."
                )

        cursor.execute("DELETE FROM STAFF WHERE STAFF_ID = :id", {"id": staff_id})

    return {"message": "Staff record deleted successfully.", "staff_id": staff_id}


# ==========================================================
# VERIFICATION REQUEST MANAGEMENT
# ==========================================================

def _resolve_default_staff_id(cursor, requested_staff_id: int | None, acting_user: dict[str, Any]) -> int:
    if requested_staff_id is not None:
        return int(requested_staff_id)
    if acting_user["role"] != ROLE_USER:
        return int(acting_user["user_id"])
    cursor.execute(
        """
        SELECT STAFF_ID FROM STAFF
        ORDER BY CASE WHEN STAFF_ROLE = 'INVESTIGATOR' THEN 0 ELSE 1 END, STAFF_ID
        FETCH FIRST 1 ROWS ONLY
        """
    )
    row = cursor.fetchone()
    if not row:
        raise HTTPException(
            status_code=400,
            detail="No staff member is available to receive verification requests yet. Please ask an administrator to register a staff account first."
        )
    return int(row[0])


def list_verification_requests(
    search: str | None = None,
    status: str | None = None,
    unlinked_only: bool = False,
    only_request_ids: list[int] | None = None,
) -> dict[str, Any]:
    if only_request_ids is not None and len(only_request_ids) == 0:
        return {"table": "VERIFICATION_REQUEST", "total_records": 0, "records": []}

    clauses = []
    params: dict[str, Any] = {}

    if search and search.strip():
        clauses.append(
            "(TO_CHAR(vr.REPORT_ID) LIKE :q OR TO_CHAR(vr.REQUEST_ID) LIKE :q "
            "OR LOWER(NVL(vr.VERIFICATION_NOTES, '')) LIKE :q "
            "OR LOWER(NVL(st.FULL_NAME, '')) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    if status and status.strip():
        clauses.append("UPPER(vr.REQUEST_STATUS) = :status")
        params["status"] = status.strip().upper()

    if unlinked_only:
        clauses.append("su.SUSPICIOUS_ID IS NULL")

    if only_request_ids is not None:
        placeholders = []
        for idx, rid in enumerate(only_request_ids):
            pname = f"rid_{idx}"
            placeholders.append(f":{pname}")
            params[pname] = int(rid)
        clauses.append(f"vr.REQUEST_ID IN ({', '.join(placeholders)})")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cols = [
        "REQUEST_ID",
        "REPORT_ID",
        "STAFF_ID",
        "STAFF_NAME",
        "VERIFICATION_NOTES",
        "REQUEST_STATUS",
        "VERIFIED_DATE",
        "SUSPICIOUS_ID",
    ]
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"""
            SELECT
                vr.REQUEST_ID,
                vr.REPORT_ID,
                vr.STAFF_ID,
                st.FULL_NAME,
                vr.VERIFICATION_NOTES,
                vr.REQUEST_STATUS,
                vr.VERIFIED_DATE,
                su.SUSPICIOUS_ID
            FROM VERIFICATION_REQUEST vr
            LEFT JOIN STAFF st ON vr.STAFF_ID = st.STAFF_ID
            LEFT JOIN SUSPICIOUS su ON vr.REQUEST_ID = su.REQUEST_ID
            {where_sql}
            ORDER BY vr.REQUEST_ID DESC
            """,
            params,
        )
        records = [serialize_row(cols, row) for row in cursor.fetchall()]

    return {
        "table": "VERIFICATION_REQUEST",
        "total_records": len(records),
        "records": records,
    }


def get_verification_request_by_id(request_id: int) -> dict[str, Any]:
    cols = [
        "REQUEST_ID",
        "REPORT_ID",
        "STAFF_ID",
        "STAFF_NAME",
        "VERIFICATION_NOTES",
        "REQUEST_STATUS",
        "VERIFIED_DATE",
        "SUSPICIOUS_ID",
    ]
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            """
            SELECT
                vr.REQUEST_ID,
                vr.REPORT_ID,
                vr.STAFF_ID,
                st.FULL_NAME,
                vr.VERIFICATION_NOTES,
                vr.REQUEST_STATUS,
                vr.VERIFIED_DATE,
                su.SUSPICIOUS_ID
            FROM VERIFICATION_REQUEST vr
            LEFT JOIN STAFF st ON vr.STAFF_ID = st.STAFF_ID
            LEFT JOIN SUSPICIOUS su ON vr.REQUEST_ID = su.REQUEST_ID
            WHERE vr.REQUEST_ID = :id
            """,
            {"id": request_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Verification request not found.")
        return serialize_row(cols, row)


def create_verification_request_record(
    data: dict[str, Any],
    acting_user: dict[str, Any],
) -> dict[str, Any]:
    report_check = validate_report_id(data["report_id"])
    if report_check["available"] and report_check["valid"] is False:
        raise HTTPException(status_code=400, detail=report_check["message"])

    request_status = data.get("request_status", "PENDING")
    if acting_user["role"] == ROLE_USER:
        request_status = "PENDING"
        verified_date = None
    else:
        verified_date = data.get("verified_date")
        if request_status in ("VERIFIED", "REJECTED") and verified_date is None:
            verified_date = datetime.now()

    with oracle_cursor(commit=True) as (_, cursor):
        staff_id = _resolve_default_staff_id(cursor, data.get("staff_id"), acting_user)
        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO VERIFICATION_REQUEST
                (REPORT_ID, STAFF_ID, VERIFICATION_NOTES, REQUEST_STATUS, VERIFIED_DATE)
            VALUES
                (:report_id, :staff_id, :verification_notes, :request_status, :verified_date)
            RETURNING REQUEST_ID INTO :new_id
            """,
            {
                "report_id": int(data["report_id"]),
                "staff_id": staff_id,
                "verification_notes": data.get("verification_notes"),
                "request_status": request_status,
                "verified_date": verified_date,
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])

    return {
        "message": "Verification request submitted successfully.",
        "report_validation": report_check,
        "record": get_verification_request_by_id(new_id),
    }


def update_verification_request_record(
    request_id: int,
    data: dict[str, Any],
) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    report_check = None
    if "report_id" in data and data["report_id"] is not None:
        report_check = validate_report_id(data["report_id"])
        if report_check["available"] and report_check["valid"] is False:
            raise HTTPException(status_code=400, detail=report_check["message"])

    updates = []
    params: dict[str, Any] = {"record_id": request_id}

    for key, col in {
        "report_id": "REPORT_ID",
        "staff_id": "STAFF_ID",
        "verification_notes": "VERIFICATION_NOTES",
        "request_status": "REQUEST_STATUS",
        "verified_date": "VERIFIED_DATE",
    }.items():
        if key in data:
            updates.append(f"{col} = :{key}")
            params[key] = data[key]

    if (
        data.get("request_status") in ("VERIFIED", "REJECTED")
        and "verified_date" not in data
    ):
        updates.append("VERIFIED_DATE = :auto_verified_date")
        params["auto_verified_date"] = datetime.now()

    if not updates:
        raise HTTPException(status_code=400, detail="No valid fields provided for update.")

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            f"UPDATE VERIFICATION_REQUEST SET {', '.join(updates)} WHERE REQUEST_ID = :record_id",
            params,
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Verification request not found.")

    result = {
        "message": "Verification request updated successfully.",
        "record": get_verification_request_by_id(request_id),
    }
    if report_check:
        result["report_validation"] = report_check
    return result


def delete_verification_request_record(request_id: int) -> dict[str, Any]:
    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "DELETE FROM VERIFICATION_REQUEST WHERE REQUEST_ID = :id",
            {"id": request_id},
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Verification request not found.")
    return {"message": "Verification request deleted successfully.", "request_id": request_id}


# ==========================================================
# SUSPICIOUS ENTITY MANAGEMENT
# ==========================================================

def list_suspicious(
    search: str | None = None,
    suspicious_type: str | None = None,
    risk_level: str | None = None,
    verification_status: str | None = None,
    verified_only: bool = False,
) -> dict[str, Any]:
    clauses = []
    params: dict[str, Any] = {}

    if verified_only:
        clauses.append("UPPER(NVL(su.VERIFICATION_STATUS, '')) = 'VERIFIED'")

    if search and search.strip():
        clauses.append(
            "(LOWER(su.SUSPICIOUS_VALUE) LIKE :q OR LOWER(su.SUSPICIOUS_TYPE) LIKE :q "
            "OR TO_CHAR(su.REQUEST_ID) LIKE :q OR TO_CHAR(NVL(vr.REPORT_ID, 0)) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    if suspicious_type and suspicious_type.strip():
        clauses.append("UPPER(su.SUSPICIOUS_TYPE) = :stype")
        params["stype"] = suspicious_type.strip().upper()

    if risk_level and risk_level.strip():
        clauses.append("UPPER(su.RISK_LEVEL) = :rlevel")
        params["rlevel"] = risk_level.strip().upper()

    if verification_status and verification_status.strip() and not verified_only:
        clauses.append("UPPER(su.VERIFICATION_STATUS) = :vstatus")
        params["vstatus"] = verification_status.strip().upper()

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cols = SUSPICIOUS_COLUMNS + ["REPORT_ID", "REQUEST_STATUS"]
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"""
            SELECT
                su.SUSPICIOUS_ID,
                su.REQUEST_ID,
                su.SUSPICIOUS_TYPE,
                su.SUSPICIOUS_VALUE,
                su.VERIFICATION_STATUS,
                su.RISK_LEVEL,
                su.CURRENT_STATUS,
                vr.REPORT_ID,
                vr.REQUEST_STATUS
            FROM SUSPICIOUS su
            LEFT JOIN VERIFICATION_REQUEST vr ON su.REQUEST_ID = vr.REQUEST_ID
            {where_sql}
            ORDER BY su.SUSPICIOUS_ID DESC
            """,
            params,
        )
        records = [serialize_row(cols, row) for row in cursor.fetchall()]

    return {
        "table": "SUSPICIOUS",
        "total_records": len(records),
        "records": records,
    }


def get_suspicious_by_id(suspicious_id: int, verified_only: bool = False) -> dict[str, Any]:
    cols = SUSPICIOUS_COLUMNS + ["REPORT_ID", "REQUEST_STATUS", "VERIFICATION_NOTES"]
    extra = " AND UPPER(NVL(su.VERIFICATION_STATUS, '')) = 'VERIFIED'" if verified_only else ""
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"""
            SELECT
                su.SUSPICIOUS_ID,
                su.REQUEST_ID,
                su.SUSPICIOUS_TYPE,
                su.SUSPICIOUS_VALUE,
                su.VERIFICATION_STATUS,
                su.RISK_LEVEL,
                su.CURRENT_STATUS,
                vr.REPORT_ID,
                vr.REQUEST_STATUS,
                vr.VERIFICATION_NOTES
            FROM SUSPICIOUS su
            LEFT JOIN VERIFICATION_REQUEST vr ON su.REQUEST_ID = vr.REQUEST_ID
            WHERE su.SUSPICIOUS_ID = :id{extra}
            """,
            {"id": suspicious_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Suspicious entity not found.")
        return serialize_row(cols, row)


def create_suspicious_record(
    data: dict[str, Any],
    acting_user: dict[str, Any],
) -> dict[str, Any]:
    """
    Create a suspicious entity.
    Respects the 1-to-1 FK + UNIQUE constraint SUSPICIOUS.REQUEST_ID -> VERIFICATION_REQUEST.REQUEST_ID.
    If request_id is omitted and report_id is supplied, creates the VERIFICATION_REQUEST
    and SUSPICIOUS record atomically in a single Oracle transaction.
    """
    report_check = None
    request_id = data.get("request_id")
    report_id = data.get("report_id")

    if not request_id and not report_id:
        raise HTTPException(
            status_code=400,
            detail="Either an existing request_id or a report_id (to create a linked verification request) is required."
        )

    if not request_id and report_id:
        report_check = validate_report_id(report_id)
        if report_check["available"] and report_check["valid"] is False:
            raise HTTPException(status_code=400, detail=report_check["message"])

    with oracle_cursor(commit=True) as (_, cursor):
        if not request_id:
            staff_id = _resolve_default_staff_id(cursor, data.get("staff_id"), acting_user)
            req_id_var = cursor.var(int)
            cursor.execute(
                """
                INSERT INTO VERIFICATION_REQUEST
                    (REPORT_ID, STAFF_ID, VERIFICATION_NOTES, REQUEST_STATUS)
                VALUES
                    (:report_id, :staff_id, :notes, :req_status)
                RETURNING REQUEST_ID INTO :new_req_id
                """,
                {
                    "report_id": int(report_id),
                    "staff_id": staff_id,
                    "notes": data.get("verification_notes") or f"Created alongside suspicious entity: {data['suspicious_value']}",
                    "req_status": "VERIFIED" if data.get("verification_status") == "VERIFIED" else "PENDING",
                    "new_req_id": req_id_var,
                },
            )
            request_id = int(req_id_var.getvalue()[0])

        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO SUSPICIOUS
                (REQUEST_ID, SUSPICIOUS_TYPE, SUSPICIOUS_VALUE, VERIFICATION_STATUS, RISK_LEVEL, CURRENT_STATUS)
            VALUES
                (:request_id, :suspicious_type, :suspicious_value, :verification_status, :risk_level, :current_status)
            RETURNING SUSPICIOUS_ID INTO :new_id
            """,
            {
                "request_id": int(request_id),
                "suspicious_type": data["suspicious_type"],
                "suspicious_value": data["suspicious_value"],
                "verification_status": data.get("verification_status", "PENDING"),
                "risk_level": data.get("risk_level", "MEDIUM"),
                "current_status": data.get("current_status", "UNDER_REVIEW"),
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])

    result = {
        "message": "Suspicious entity created successfully.",
        "record": get_suspicious_by_id(new_id),
    }
    if report_check:
        result["report_validation"] = report_check
    return result


def update_suspicious_record(suspicious_id: int, data: dict[str, Any]) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    updates = []
    params: dict[str, Any] = {"record_id": suspicious_id}
    for key, col in {
        "request_id": "REQUEST_ID",
        "suspicious_type": "SUSPICIOUS_TYPE",
        "suspicious_value": "SUSPICIOUS_VALUE",
        "verification_status": "VERIFICATION_STATUS",
        "risk_level": "RISK_LEVEL",
        "current_status": "CURRENT_STATUS",
    }.items():
        if key in data:
            updates.append(f"{col} = :{key}")
            params[key] = data[key]

    if not updates:
        raise HTTPException(status_code=400, detail="No valid fields provided for update.")

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            f"UPDATE SUSPICIOUS SET {', '.join(updates)} WHERE SUSPICIOUS_ID = :record_id",
            params,
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Suspicious entity not found.")

    return {
        "message": "Suspicious entity updated successfully.",
        "record": get_suspicious_by_id(suspicious_id),
    }


def delete_suspicious_record(suspicious_id: int) -> dict[str, Any]:
    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "DELETE FROM SUSPICIOUS WHERE SUSPICIOUS_ID = :id",
            {"id": suspicious_id},
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Suspicious entity not found.")
    return {"message": "Suspicious entity deleted successfully.", "suspicious_id": suspicious_id}
