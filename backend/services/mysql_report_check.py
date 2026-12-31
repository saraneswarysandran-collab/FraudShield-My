import logging
from typing import Any

from backend.database.mysql import get_connection as get_mysql_connection

logger = logging.getLogger("fraudshield.mysql_check")


def validate_report_id(report_id: int) -> dict[str, Any]:
    """
    Validate a logical REPORT_ID against Adlina's MySQL FRAUD_REPORT table
    when the MySQL service is reachable.

    Does NOT create any cross-database foreign key.
    If MySQL is offline/unreachable, returns available=False, valid=None so
    Module 1 and Module 4 remain operational with a clear warning.
    """
    connection = None
    cursor = None
    try:
        connection = get_mysql_connection()
        cursor = connection.cursor()
        cursor.execute(
            "SELECT REPORT_ID FROM FRAUD_REPORT WHERE REPORT_ID = %s",
            (int(report_id),)
        )
        row = cursor.fetchone()
        if row:
            return {
                "available": True,
                "valid": True,
                "report_id": int(report_id),
                "message": f"Report ID {report_id} verified in MySQL FRAUD_REPORT.",
            }
        return {
            "available": True,
            "valid": False,
            "report_id": int(report_id),
            "message": f"Report ID {report_id} was not found in MySQL FRAUD_REPORT.",
        }
    except Exception as error:
        logger.info("MySQL REPORT_ID validation unavailable: %s", type(error).__name__)
        return {
            "available": False,
            "valid": None,
            "report_id": int(report_id),
            "message": (
                "MySQL report service is currently unreachable; "
                "Report ID was recorded without cross-database verification."
            ),
        }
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
