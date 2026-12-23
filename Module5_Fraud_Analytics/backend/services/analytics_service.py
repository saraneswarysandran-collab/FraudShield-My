
from backend.database.postgresql_connection import get_connection
from backend.schemas.analytics_schema import (
    NotificationCreate,
    NotificationUpdate
)


# ==========================================
# 1. FRAUD NOTIFICATION MANAGEMENT
# ==========================================

# SELECT, SEARCH and FILTER
def get_notifications(
    search=None,
    status=None,
    is_read=None,
    notif_type=None
):
    query = """
        SELECT *
        FROM fraud_notification
        WHERE 1 = 1
    """

    params = []

    if search:
        query += """
            AND (
                message ILIKE %s
                OR notif_type ILIKE %s
                OR CAST(reportid AS TEXT) ILIKE %s
            )
        """

        keyword = f"%{search}%"
        params.extend([keyword, keyword, keyword])

    if status:
        query += " AND notification_status = %s"
        params.append(status)

    if is_read is not None:
        query += " AND is_read = %s"
        params.append(is_read)

    if notif_type:
        query += " AND notif_type = %s"
        params.append(notif_type)

    query += " ORDER BY created_at DESC, notif_id DESC"

    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(query, params)
            return cursor.fetchall()


# SELECT notification by ID
def get_notification(notif_id):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT *
                FROM fraud_notification
                WHERE notif_id = %s
            """, (notif_id,))

            return cursor.fetchone()


# INSERT notification
def create_notification(data: NotificationCreate):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO fraud_notification (
                    staffid,
                    reportid,
                    notif_type,
                    message
                )
                VALUES (%s, %s, %s, %s)

                ON CONFLICT (reportid, notif_type)
                DO NOTHING

                RETURNING *
            """, (
                data.staffid,
                data.reportid,
                data.notif_type,
                data.message
            ))

            result = cursor.fetchone()

            if result is not None:
                return result, True

            # Return existing notification
            cursor.execute("""
                SELECT *
                FROM fraud_notification
                WHERE reportid = %s
                AND notif_type = %s
            """, (
                data.reportid,
                data.notif_type
            ))

            return cursor.fetchone(), False


# UPDATE notification information
def update_notification(
    notif_id,
    data: NotificationUpdate
):
    fields = data.model_dump(exclude_unset=True)

    allowed_fields = {
        "staffid",
        "notif_type",
        "message"
    }

    fields = {
        key: value
        for key, value in fields.items()
        if key in allowed_fields
    }

    # Only staffid is nullable in the database.
    if any(
        fields.get(key) is None
        for key in ("notif_type", "message")
        if key in fields
    ):
        raise ValueError(
            "Notification type and message cannot be null."
        )

    if not fields:
        return get_notification(notif_id)

    assignments = ", ".join(
        f"{key} = %s" for key in fields
    )

    params = list(fields.values())
    params.append(notif_id)

    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(f"""
                UPDATE fraud_notification
                SET {assignments}
                WHERE notif_id = %s
                RETURNING *
            """, params)

            return cursor.fetchone()


# Mark notification as read
def mark_notification_read(notif_id):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE fraud_notification
                SET is_read = TRUE
                WHERE notif_id = %s
                RETURNING *
            """, (notif_id,))

            return cursor.fetchone()


# Resolve notification
# Call only after the report workflow is completed.
def resolve_notification(notif_id):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE fraud_notification
                SET notification_status = 'Resolved',
                    is_read = TRUE,
                    resolved_at = COALESCE(
                        resolved_at,
                        CURRENT_TIMESTAMP
                    )
                WHERE notif_id = %s
                RETURNING *
            """, (notif_id,))

            return cursor.fetchone()


# Notification statistics
def get_notification_summary():
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    COUNT(*) AS total_notifications,

                    COUNT(*) FILTER (
                        WHERE is_read = FALSE
                    ) AS unread_notifications,

                    COUNT(*) FILTER (
                        WHERE is_read = TRUE
                    ) AS read_notifications,

                    COUNT(*) FILTER (
                        WHERE notification_status = 'Active'
                    ) AS active_notifications,

                    COUNT(*) FILTER (
                        WHERE notification_status = 'Resolved'
                    ) AS resolved_notifications

                FROM fraud_notification
            """)

            return cursor.fetchone()


# ==========================================
# 2. FRAUD ANALYTICS MANAGEMENT
# ==========================================

# Retrieve stored analytical records
def get_analytics(
    period_type="Monthly",
    period_start=None,
    period_end=None
):
    query = """
        SELECT *
        FROM fraud_analyze
        WHERE period_type = %s
    """

    params = [period_type]

    if period_start:
        query += " AND period_start >= %s"
        params.append(period_start)

    if period_end:
        query += " AND period_end <= %s"
        params.append(period_end)

    query += """
        ORDER BY period_start DESC,
                 total_report DESC
    """

    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(query, params)
            return cursor.fetchall()


# Analytics summary for a specific period
def get_analytics_summary(
    period_type,
    period_start,
    period_end
):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    COALESCE(
                        SUM(total_report), 0
                    ) AS total_report,

                    COALESCE(
                        SUM(total_loss_amount), 0
                    ) AS total_loss_amount,

                    COALESCE(
                        SUM(total_suspicious), 0
                    ) AS total_suspicious,

                    COALESCE(
                        SUM(total_neutralized), 0
                    ) AS total_neutralized

                FROM fraud_analyze

                WHERE period_type = %s
                AND period_start = %s
                AND period_end = %s
            """, (
                period_type,
                period_start,
                period_end
            ))

            return cursor.fetchone()


# Fraud category analysis
def get_category_analysis(
    period_type,
    period_start,
    period_end
):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    fraudtypeid,

                    SUM(total_report) AS total_report,

                    SUM(total_loss_amount)
                        AS total_loss_amount,

                    SUM(total_suspicious)
                        AS total_suspicious,

                    SUM(total_neutralized)
                        AS total_neutralized,

                    COALESCE(
                        ROUND(
                            100.0 * SUM(total_report)
                            / NULLIF(
                                SUM(SUM(total_report)) OVER (),
                                0
                            ),
                            2
                        ),
                        0
                    ) AS percentage

                FROM fraud_analyze

                WHERE period_type = %s
                AND period_start = %s
                AND period_end = %s

                GROUP BY fraudtypeid
                ORDER BY total_report DESC
            """, (
                period_type,
                period_start,
                period_end
            ))

            return cursor.fetchall()


# ==========================================
# 3. NEUTRALIZED MANAGEMENT
# ==========================================

# SELECT and JOIN
# Internal staff records, not public API data.

def get_neutralized_records():
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT
                    n.neutralizedid,
                    n.notif_id,
                    n.suspiciousid,
                    n.caseid,
                    n.action_taken,
                    n.staffid,
                    n.neutralized_date,
                    n.public_noted,
                    fn.reportid,
                    fn.notif_type,
                    fn.notification_status

                FROM neutralized AS n

                INNER JOIN fraud_notification AS fn
                    ON n.notif_id = fn.notif_id

                ORDER BY n.neutralized_date DESC
            """)

            return cursor.fetchall()



# Retrieve neutralized record by ID
def get_neutralized_record(neutralizedid):
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT *
                FROM neutralized
                WHERE neutralizedid = %s
            """, (neutralizedid,))

            return cursor.fetchone()
