from contextlib import closing
from datetime import date

from backend.database.postgresql_connection import get_connection
from backend.database.oracle_connection import get_oracle_connection
from backend.services.report_service import fetch_data


def get_suspicious_statistics(period_start, period_end):

    with closing(get_oracle_connection()) as conn:
        with closing(conn.cursor()) as cursor:

            cursor.execute("""
                SELECT
                    vr.REPORT_ID,
                    COUNT(DISTINCT s.SUSPICIOUS_ID)
                FROM SUSPICIOUS s
                JOIN VERIFICATION_REQUEST vr
                    ON s.REQUEST_ID = vr.REQUEST_ID
                WHERE vr.VERIFIED_DATE >= :start_date
                    AND vr.VERIFIED_DATE < :end_date
                GROUP BY vr.REPORT_ID
            """, {
                "start_date": period_start,
                "end_date": period_end
            })

            return {
                int(row[0]): int(row[1])
                for row in cursor.fetchall()
            }


def get_neutralized_statistics(period_start, period_end):

    with closing(get_connection()) as conn:
        with closing(conn.cursor()) as cursor:

            cursor.execute("""
                SELECT
                    fn.reportid,
                    COUNT(DISTINCT n.suspiciousid)
                        AS total_neutralized
                FROM neutralized n
                JOIN fraud_notification fn
                    ON n.notif_id = fn.notif_id
                WHERE n.neutralized_date >= %s
                    AND n.neutralized_date < %s
                GROUP BY fn.reportid
            """, (period_start, period_end))

            return {
                row["reportid"]: row["total_neutralized"]
                for row in cursor.fetchall()
            }


def generate_analytics(period_type, period_start, period_end):

    if period_type not in ("Monthly", "Yearly"):
        raise ValueError("Invalid period type")

    if period_end <= period_start:
        raise ValueError("Invalid period dates")

    # Retrieve report statistics from MySQL
    statistics = fetch_data("""
        SELECT
            ft.fraud_type_id,
            ft.type_name,
            COUNT(fr.report_id) AS total_report,
            COALESCE(SUM(fr.loss_amount), 0)
                AS total_loss_amount
        FROM fraud_type ft
        LEFT JOIN fraud_report fr
            ON ft.fraud_type_id = fr.fraud_type_id
            AND fr.incident_date >= %s
            AND fr.incident_date < %s
        GROUP BY ft.fraud_type_id, ft.type_name
        ORDER BY ft.fraud_type_id
    """, (period_start, period_end))

    # Retrieve report and fraud category relationships
    reports = fetch_data("""
        SELECT report_id, fraud_type_id
        FROM fraud_report
    """, ())

    report_categories = {
        row["report_id"]: row["fraud_type_id"]
        for row in reports
    }

    # Retrieve suspicious statistics from Oracle
    suspicious = get_suspicious_statistics(
        period_start,
        period_end
    )

    # Retrieve neutralized statistics from PostgreSQL
    neutralized = get_neutralized_statistics(
        period_start,
        period_end
    )

    suspicious_by_category = {}
    neutralized_by_category = {}

    for report_id, total in suspicious.items():

        category = report_categories.get(report_id)

        if category is None:
            raise ValueError(
                f"Report {report_id} not found in MySQL"
            )

        suspicious_by_category[category] = (
            suspicious_by_category.get(category, 0) + total
        )

    for report_id, total in neutralized.items():

        category = report_categories.get(report_id)

        if category is None:
            raise ValueError(
                f"Report {report_id} not found in MySQL"
            )

        neutralized_by_category[category] = (
            neutralized_by_category.get(category, 0) + total
        )

    # Store all statistics in PostgreSQL
    with closing(get_connection()) as conn:
        with closing(conn.cursor()) as cursor:

            for row in statistics:

                fraud_type_id = row["fraud_type_id"]

                cursor.execute("""
                    INSERT INTO fraud_analyze (
                        fraudtypeid,
                        total_report,
                        total_loss_amount,
                        total_suspicious,
                        total_neutralized,
                        period_type,
                        period_start,
                        period_end
                    )
                    VALUES (
                        %s, %s, %s, %s,
                        %s, %s, %s, %s
                    )

                    ON CONFLICT (
                        fraudtypeid,
                        period_type,
                        period_start,
                        period_end
                    )
                    DO UPDATE SET
                        total_report =
                            EXCLUDED.total_report,
                        total_loss_amount =
                            EXCLUDED.total_loss_amount,
                        total_suspicious =
                            EXCLUDED.total_suspicious,
                        total_neutralized =
                            EXCLUDED.total_neutralized,
                        generated_at = CURRENT_TIMESTAMP
                """, (
                    fraud_type_id,
                    row["total_report"],
                    row["total_loss_amount"],
                    suspicious_by_category.get(
                        fraud_type_id, 0
                    ),
                    neutralized_by_category.get(
                        fraud_type_id, 0
                    ),
                    period_type,
                    period_start,
                    period_end
                ))

        conn.commit()

    return {
        "message": "Analytics generated successfully",
        "period_type": period_type,
        "period_start": period_start,
        "period_end": period_end,
        "categories_processed": len(statistics)
    }


def generate_monthly_analytics(year, month):

    period_start = date(year, month, 1)

    if month == 12:
        period_end = date(year + 1, 1, 1)
    else:
        period_end = date(year, month + 1, 1)

    return generate_analytics(
        "Monthly",
        period_start,
        period_end
    )


def generate_yearly_analytics(year):

    return generate_analytics(
        "Yearly",
        date(year, 1, 1),
        date(year + 1, 1, 1)
    )