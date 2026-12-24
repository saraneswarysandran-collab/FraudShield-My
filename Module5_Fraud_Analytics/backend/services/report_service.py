
from contextlib import closing
from backend.database.mysql_connection import get_mysql_connection


# Execute SELECT queries on Adlina's database
def fetch_data(query, params=()):
    with closing(get_mysql_connection()) as conn:
        with closing(conn.cursor(dictionary=True)) as cursor:
            cursor.execute(query, params)
            return cursor.fetchall()


# Retrieve all fraud reports
def get_fraud_reports():
    return fetch_data("""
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


# Retrieve fraud categories
def get_fraud_types():
    return fetch_data("""
        SELECT
            fraud_type_id,
            type_name,
            description
        FROM fraud_type
        ORDER BY fraud_type_id
    """)


# Calculate total reports and financial losses
def get_report_summary():
    rows = fetch_data("""
        SELECT
            COUNT(*) AS total_reports,
            COALESCE(SUM(loss_amount), 0)
                AS total_loss_amount
        FROM fraud_report
    """)

    return rows[0]


# Analyse fraud reports by category
def get_category_statistics():
    return fetch_data("""
        SELECT
            ft.fraud_type_id,
            ft.type_name,
            COUNT(fr.report_id) AS total_reports,
            COALESCE(SUM(fr.loss_amount), 0)
                AS total_loss_amount
        FROM fraud_type ft
        LEFT JOIN fraud_report fr
            ON ft.fraud_type_id = fr.fraud_type_id
        GROUP BY
            ft.fraud_type_id,
            ft.type_name
        ORDER BY total_reports DESC
    """)


# Analyse report status distribution
def get_report_status_summary():
    return fetch_data("""
        SELECT
            COALESCE(report_status, 'Unknown')
                AS report_status,
            COUNT(*) AS total
        FROM fraud_report
        GROUP BY COALESCE(report_status, 'Unknown')
        ORDER BY total DESC
    """)


# Analyse monthly incident trends
def get_monthly_trends():
    return fetch_data("""
        SELECT
            DATE_FORMAT(incident_date, '%Y-%m')
                AS month,
            COUNT(*) AS total_reports,
            COALESCE(SUM(loss_amount), 0)
                AS total_loss_amount
        FROM fraud_report
        WHERE incident_date IS NOT NULL
        GROUP BY DATE_FORMAT(incident_date, '%Y-%m')
        ORDER BY month
    """)


# Validate report ID
def validate_report_id(reportid):
    rows = fetch_data("""
        SELECT report_id
        FROM fraud_report
        WHERE report_id = %s
    """, (reportid,))

    return bool(rows)
