
from backend.database.mysql_connection import get_connection


# GET ALL FRAUD REPORTS
def get_all_reports():
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT *
                FROM FRAUD_REPORT
                ORDER BY report_id
            """)
            return cursor.fetchall()
    finally:
        conn.close()


# GET FRAUD REPORT BY ID
def get_report_by_id(report_id: int):
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT *
                FROM FRAUD_REPORT
                WHERE report_id = %s
            """, (report_id,))

            return cursor.fetchone()
    finally:
        conn.close()


# CREATE FRAUD REPORT
def create_report(data):
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO FRAUD_REPORT (
                    user_id,
                    fraud_type_id,
                    staff_id,
                    report_title,
                    incident_description,
                    incident_date,
                    loss_amount,
                    report_status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """, (
                data.user_id,
                data.fraud_type_id,
                data.staff_id,
                data.report_title,
                data.incident_description,
                data.incident_date,
                data.loss_amount,
                data.report_status
            ))

            report_id = cursor.lastrowid

        conn.commit()
        return report_id

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# UPDATE FRAUD REPORT
def update_report(report_id: int, data):
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE FRAUD_REPORT
                SET
                    user_id = %s,
                    fraud_type_id = %s,
                    staff_id = %s,
                    report_title = %s,
                    incident_description = %s,
                    incident_date = %s,
                    loss_amount = %s,
                    report_status = %s
                WHERE report_id = %s
            """, (
                data.user_id,
                data.fraud_type_id,
                data.staff_id,
                data.report_title,
                data.incident_description,
                data.incident_date,
                data.loss_amount,
                data.report_status,
                report_id
            ))

            affected = cursor.rowcount

        conn.commit()
        return affected

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# DELETE FRAUD REPORT
def delete_report(report_id: int):
    conn = get_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                DELETE FROM FRAUD_REPORT
                WHERE report_id = %s
            """, (report_id,))

            affected = cursor.rowcount

        conn.commit()
        return affected

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
