import logging
from contextlib import contextmanager
from datetime import date, datetime
from decimal import Decimal
from typing import Any

import oracledb
from fastapi import HTTPException

from database.oracle_connection import get_oracle_connection

logger = logging.getLogger("fraudshield.db")


def serialize_value(value: Any) -> Any:
    """Convert Oracle driver values into JSON-serializable types."""
    if value is None:
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return int(value) if value == int(value) else float(value)
    if hasattr(value, "read"):
        return value.read()
    return value


def serialize_row(columns: list[str], row: tuple) -> dict[str, Any]:
    """Serialize a DB row into a lowercase-keyed dict, always stripping password_hash."""
    result = {}
    for col, val in zip(columns, row):
        key = col.lower()
        if key == "password_hash":
            continue
        result[key] = serialize_value(val)
    return result


@contextmanager
def oracle_cursor(commit: bool = False):
    """Managed Oracle connection and cursor with automatic rollback/close."""
    connection = None
    cursor = None
    try:
        connection = get_oracle_connection()
        cursor = connection.cursor()
        yield connection, cursor
        if commit:
            connection.commit()
    except HTTPException:
        if connection:
            connection.rollback()
        raise
    except oracledb.Error as error:
        if connection:
            connection.rollback()
        raise map_oracle_error(error)
    except RuntimeError as error:
        if connection:
            connection.rollback()
        logger.error("Oracle configuration error: %s", error)
        raise HTTPException(
            status_code=503,
            detail="Database service is not configured or unavailable."
        )
    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass
        if connection:
            try:
                connection.close()
            except Exception:
                pass


def map_oracle_error(error: Exception) -> HTTPException:
    """Convert Oracle database exceptions into safe, accurate HTTP responses."""
    message = str(error)
    logger.warning("Oracle error: %s", message)

    if "ORA-00001" in message:
        if "UQ_USER_EMAIL" in message or "UQ_STAFF_EMAIL" in message:
            detail = "An account with this email address already exists."
        elif "UQ_USER_USERNAME" in message or "UQ_STAFF_USERNAME" in message:
            detail = "An account with this username already exists."
        elif "UQ_EVIDENCE_TYPE_NAME" in message:
            detail = "An evidence type with this name already exists."
        elif "UQ_SUSPICIOUS_REQUEST" in message:
            detail = "This verification request is already linked to a suspicious entity."
        else:
            detail = "A record with this unique value already exists."
        return HTTPException(status_code=409, detail=detail)

    if "ORA-02291" in message:
        if "FK_EVIDENCE_TYPE" in message:
            detail = "Selected evidence type does not exist."
        elif "FK_VERIFICATION_STAFF" in message:
            detail = "Selected staff member does not exist."
        elif "FK_SUSPICIOUS_REQUEST" in message:
            detail = "Selected verification request does not exist."
        else:
            detail = "A referenced record does not exist."
        return HTTPException(status_code=400, detail=detail)

    if "ORA-02292" in message:
        return HTTPException(
            status_code=409,
            detail="Cannot delete this record because other records still depend on it."
        )

    if "ORA-02290" in message:
        return HTTPException(
            status_code=400,
            detail="One or more values violate the allowed database constraints."
        )

    if "ORA-01400" in message or "ORA-01407" in message:
        return HTTPException(
            status_code=400,
            detail="A required field is missing or cannot be empty."
        )

    if "ORA-12899" in message:
        return HTTPException(
            status_code=400,
            detail="One or more input values exceed the maximum allowed length."
        )

    if "DPY-6005" in message or "ORA-12170" in message or "ORA-12541" in message or "ORA-12514" in message:
        return HTTPException(
            status_code=503,
            detail="Unable to connect to the Oracle database. Please try again shortly."
        )

    return HTTPException(
        status_code=500,
        detail="A database error occurred while processing your request."
    )
