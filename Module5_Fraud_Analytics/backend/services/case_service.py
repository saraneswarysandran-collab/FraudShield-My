
from contextlib import closing

from backend.database.mssql_connection import get_mssql_connection


def get_fraud_cases():
    with closing(get_mssql_connection()) as conn:
        with closing(conn.cursor()) as cursor:
            cursor.execute("""
                SELECT
                    fc.CaseID AS caseid,
                    fc.ReportID AS reportid,
                    fc.InvestigatorID AS investigatorid,
                    fc.StaffID AS staffid,
                    fc.caseTitle AS case_title,
                    fc.caseStatus AS case_status,
                    fc.investigationStartDate AS start_date,
                    fc.investigationEndDate AS end_date
                FROM dbo.FRAUD_CASE fc
                ORDER BY fc.CaseID DESC
            """)

            return cursor.fetchall()


def get_fraud_case_by_id(caseid: int):
    with closing(get_mssql_connection()) as conn:
        with closing(conn.cursor()) as cursor:
            cursor.execute("""
                SELECT
                    CaseID AS caseid,
                    ReportID AS reportid,
                    StaffID AS staffid,
                    caseStatus AS case_status
                FROM dbo.FRAUD_CASE
                WHERE CaseID = %s
            """, (caseid,))

            return cursor.fetchone()


def validate_case_id(caseid: int):
    return get_fraud_case_by_id(caseid) is not None


def get_case_summary():
    with closing(get_mssql_connection()) as conn:
        with closing(conn.cursor()) as cursor:
            cursor.execute("""
                SELECT
                    caseStatus AS case_status,
                    COUNT(*) AS total
                FROM dbo.FRAUD_CASE
                GROUP BY caseStatus
            """)

            return cursor.fetchall()



def validate_case_report(caseid: int, reportid: int):
    case = get_fraud_case_by_id(caseid)

    if case is None:
        return False

    return case["reportid"] == reportid
