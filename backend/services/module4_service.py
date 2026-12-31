from datetime import date
from typing import Any

from fastapi import HTTPException

from backend.core.db_utils import oracle_cursor, serialize_row
from backend.services.file_storage import SAFE_STORED_KEY, delete_stored_file
from backend.services.mysql_report_check import validate_report_id

EVIDENCE_TYPE_COLUMNS = [
    "EVIDENCE_TYPE_ID",
    "TYPE_NAME",
    "DESCRIPTION",
    "EVIDENCE_COUNT",
]

EVIDENCE_COLUMNS = [
    "EVIDENCE_ID",
    "EVIDENCE_TYPE_ID",
    "TYPE_NAME",
    "REPORT_ID",
    "EVIDENCE_NAME",
    "EVIDENCE_DESCRIPTION",
    "EVIDENCE_DATE",
    "EVIDENCE_FILE_PATH",
]


def _enrich_evidence(record: dict[str, Any]) -> dict[str, Any]:
    """Add safe download metadata without ever exposing server filesystem paths."""
    file_key = record.get("evidence_file_path")
    has_file = bool(file_key and SAFE_STORED_KEY.match(str(file_key)))
    record["has_file"] = has_file
    record["download_url"] = f"/api/evidence/{record['evidence_id']}/download" if has_file else None
    return record


# ==========================================================
# EVIDENCE TYPE MANAGEMENT
# ==========================================================

def list_evidence_types(search: str | None = None) -> dict[str, Any]:
    clauses = []
    params: dict[str, Any] = {}

    if search and search.strip():
        clauses.append(
            "(LOWER(et.TYPE_NAME) LIKE :q OR LOWER(NVL(et.DESCRIPTION, '')) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"""
            SELECT
                et.EVIDENCE_TYPE_ID,
                et.TYPE_NAME,
                et.DESCRIPTION,
                COUNT(e.EVIDENCE_ID) AS EVIDENCE_COUNT
            FROM EVIDENCE_TYPE et
            LEFT JOIN EVIDENCE e ON et.EVIDENCE_TYPE_ID = e.EVIDENCE_TYPE_ID
            {where_sql}
            GROUP BY et.EVIDENCE_TYPE_ID, et.TYPE_NAME, et.DESCRIPTION
            ORDER BY et.EVIDENCE_TYPE_ID DESC
            """,
            params,
        )
        records = [serialize_row(EVIDENCE_TYPE_COLUMNS, row) for row in cursor.fetchall()]

    return {
        "table": "EVIDENCE_TYPE",
        "total_records": len(records),
        "records": records,
    }


def get_evidence_type_by_id(evidence_type_id: int) -> dict[str, Any]:
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            """
            SELECT
                et.EVIDENCE_TYPE_ID,
                et.TYPE_NAME,
                et.DESCRIPTION,
                COUNT(e.EVIDENCE_ID) AS EVIDENCE_COUNT
            FROM EVIDENCE_TYPE et
            LEFT JOIN EVIDENCE e ON et.EVIDENCE_TYPE_ID = e.EVIDENCE_TYPE_ID
            WHERE et.EVIDENCE_TYPE_ID = :id
            GROUP BY et.EVIDENCE_TYPE_ID, et.TYPE_NAME, et.DESCRIPTION
            """,
            {"id": evidence_type_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Evidence type not found.")
        return serialize_row(EVIDENCE_TYPE_COLUMNS, row)


def create_evidence_type_record(data: dict[str, Any]) -> dict[str, Any]:
    with oracle_cursor(commit=True) as (_, cursor):
        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO EVIDENCE_TYPE (TYPE_NAME, DESCRIPTION)
            VALUES (:type_name, :description)
            RETURNING EVIDENCE_TYPE_ID INTO :new_id
            """,
            {
                "type_name": data["type_name"],
                "description": data.get("description"),
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])
    return {
        "message": "Evidence type created successfully.",
        "record": get_evidence_type_by_id(new_id),
    }


def update_evidence_type_record(evidence_type_id: int, data: dict[str, Any]) -> dict[str, Any]:
    if not data:
        raise HTTPException(status_code=400, detail="No update information provided.")

    updates = []
    params: dict[str, Any] = {"record_id": evidence_type_id}
    for key, col in {"type_name": "TYPE_NAME", "description": "DESCRIPTION"}.items():
        if key in data:
            updates.append(f"{col} = :{key}")
            params[key] = data[key]

    if not updates:
        raise HTTPException(status_code=400, detail="No valid fields provided for update.")

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            f"UPDATE EVIDENCE_TYPE SET {', '.join(updates)} WHERE EVIDENCE_TYPE_ID = :record_id",
            params,
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Evidence type not found.")

    return {
        "message": "Evidence type updated successfully.",
        "record": get_evidence_type_by_id(evidence_type_id),
    }


def delete_evidence_type_record(evidence_type_id: int) -> dict[str, Any]:
    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "DELETE FROM EVIDENCE_TYPE WHERE EVIDENCE_TYPE_ID = :id",
            {"id": evidence_type_id},
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Evidence type not found.")
    return {
        "message": "Evidence type deleted successfully.",
        "evidence_type_id": evidence_type_id,
    }


# ==========================================================
# EVIDENCE MANAGEMENT
# ==========================================================

def list_evidence(
    search: str | None = None,
    evidence_type_id: int | None = None,
    report_id: int | None = None,
) -> dict[str, Any]:
    clauses = []
    params: dict[str, Any] = {}

    if search and search.strip():
        clauses.append(
            "(LOWER(e.EVIDENCE_NAME) LIKE :q OR LOWER(NVL(e.EVIDENCE_DESCRIPTION, '')) LIKE :q "
            "OR LOWER(NVL(et.TYPE_NAME, '')) LIKE :q OR TO_CHAR(e.REPORT_ID) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    if evidence_type_id is not None:
        clauses.append("e.EVIDENCE_TYPE_ID = :etype_id")
        params["etype_id"] = int(evidence_type_id)

    if report_id is not None:
        clauses.append("e.REPORT_ID = :report_id")
        params["report_id"] = int(report_id)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            f"""
            SELECT
                e.EVIDENCE_ID,
                e.EVIDENCE_TYPE_ID,
                et.TYPE_NAME,
                e.REPORT_ID,
                e.EVIDENCE_NAME,
                e.EVIDENCE_DESCRIPTION,
                e.EVIDENCE_DATE,
                e.EVIDENCE_FILE_PATH
            FROM EVIDENCE e
            LEFT JOIN EVIDENCE_TYPE et ON e.EVIDENCE_TYPE_ID = et.EVIDENCE_TYPE_ID
            {where_sql}
            ORDER BY e.EVIDENCE_ID DESC
            """,
            params,
        )
        records = [
            _enrich_evidence(serialize_row(EVIDENCE_COLUMNS, row))
            for row in cursor.fetchall()
        ]

    return {
        "table": "EVIDENCE",
        "total_records": len(records),
        "records": records,
    }


def get_evidence_by_id(evidence_id: int) -> dict[str, Any]:
    with oracle_cursor() as (_, cursor):
        cursor.execute(
            """
            SELECT
                e.EVIDENCE_ID,
                e.EVIDENCE_TYPE_ID,
                et.TYPE_NAME,
                e.REPORT_ID,
                e.EVIDENCE_NAME,
                e.EVIDENCE_DESCRIPTION,
                e.EVIDENCE_DATE,
                e.EVIDENCE_FILE_PATH
            FROM EVIDENCE e
            LEFT JOIN EVIDENCE_TYPE et ON e.EVIDENCE_TYPE_ID = et.EVIDENCE_TYPE_ID
            WHERE e.EVIDENCE_ID = :id
            """,
            {"id": evidence_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Evidence record not found.")
        return _enrich_evidence(serialize_row(EVIDENCE_COLUMNS, row))


def create_evidence_record(
    data: dict[str, Any],
    stored_file_key: str | None = None,
) -> dict[str, Any]:
    report_check = validate_report_id(data["report_id"])
    if report_check["available"] and report_check["valid"] is False:
        if stored_file_key:
            delete_stored_file(stored_file_key)
        raise HTTPException(status_code=400, detail=report_check["message"])

    ev_date = data.get("evidence_date") or date.today()
    try:
        with oracle_cursor(commit=True) as (_, cursor):
            new_id_var = cursor.var(int)
            cursor.execute(
                """
                INSERT INTO EVIDENCE
                    (EVIDENCE_TYPE_ID, REPORT_ID, EVIDENCE_NAME, EVIDENCE_DESCRIPTION, EVIDENCE_DATE, EVIDENCE_FILE_PATH)
                VALUES
                    (:evidence_type_id, :report_id, :evidence_name, :evidence_description, :evidence_date, :evidence_file_path)
                RETURNING EVIDENCE_ID INTO :new_id
                """,
                {
                    "evidence_type_id": int(data["evidence_type_id"]),
                    "report_id": int(data["report_id"]),
                    "evidence_name": data["evidence_name"],
                    "evidence_description": data.get("evidence_description"),
                    "evidence_date": ev_date,
                    "evidence_file_path": stored_file_key,
                    "new_id": new_id_var,
                },
            )
            new_id = int(new_id_var.getvalue()[0])
    except Exception:
        if stored_file_key:
            delete_stored_file(stored_file_key)
        raise

    return {
        "message": "Evidence record created successfully.",
        "report_validation": report_check,
        "record": get_evidence_by_id(new_id),
    }


def update_evidence_record(
    evidence_id: int,
    data: dict[str, Any],
    new_file_key: str | None = None,
) -> dict[str, Any]:
    if not data and new_file_key is None:
        raise HTTPException(status_code=400, detail="No update information provided.")

    report_check = None
    if "report_id" in data and data["report_id"] is not None:
        report_check = validate_report_id(data["report_id"])
        if report_check["available"] and report_check["valid"] is False:
            if new_file_key:
                delete_stored_file(new_file_key)
            raise HTTPException(status_code=400, detail=report_check["message"])

    old_file_key = None
    updates = []
    params: dict[str, Any] = {"record_id": evidence_id}
    for key, col in {
        "evidence_type_id": "EVIDENCE_TYPE_ID",
        "report_id": "REPORT_ID",
        "evidence_name": "EVIDENCE_NAME",
        "evidence_description": "EVIDENCE_DESCRIPTION",
        "evidence_date": "EVIDENCE_DATE",
    }.items():
        if key in data:
            updates.append(f"{col} = :{key}")
            params[key] = data[key]

    if new_file_key is not None:
        updates.append("EVIDENCE_FILE_PATH = :evidence_file_path")
        params["evidence_file_path"] = new_file_key

    try:
        with oracle_cursor(commit=True) as (_, cursor):
            cursor.execute(
                "SELECT EVIDENCE_FILE_PATH FROM EVIDENCE WHERE EVIDENCE_ID = :id",
                {"id": evidence_id},
            )
            existing = cursor.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Evidence record not found.")
            old_file_key = existing[0]

            cursor.execute(
                f"UPDATE EVIDENCE SET {', '.join(updates)} WHERE EVIDENCE_ID = :record_id",
                params,
            )
    except Exception:
        if new_file_key:
            delete_stored_file(new_file_key)
        raise

    if new_file_key and old_file_key and old_file_key != new_file_key:
        delete_stored_file(old_file_key)

    result = {
        "message": "Evidence record updated successfully.",
        "record": get_evidence_by_id(evidence_id),
    }
    if report_check:
        result["report_validation"] = report_check
    return result


def delete_evidence_record(evidence_id: int) -> dict[str, Any]:
    old_file_key = None
    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "SELECT EVIDENCE_FILE_PATH FROM EVIDENCE WHERE EVIDENCE_ID = :id",
            {"id": evidence_id},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Evidence record not found.")
        old_file_key = row[0]

        cursor.execute("DELETE FROM EVIDENCE WHERE EVIDENCE_ID = :id", {"id": evidence_id})

    if old_file_key:
        delete_stored_file(old_file_key)

    return {"message": "Evidence record deleted successfully.", "evidence_id": evidence_id}
