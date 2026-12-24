from backend.database.sqlserver_connection import get_connection


# =====================================
# HELPER FUNCTION
# =====================================

def fetch_all(cursor):
    columns = [column[0] for column in cursor.description]
    return [
        dict(zip(columns, row))
        for row in cursor.fetchall()
    ]


# =====================================
# INVESTIGATOR CRUD
# =====================================

def get_all_investigators():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM INVESTIGATOR
        ORDER BY InvestigatorID
    """)

    result = fetch_all(cursor)

    conn.close()
    return result


def add_investigator(name, email, position):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO INVESTIGATOR
        (investigatorName, email, position)
        VALUES (?, ?, ?)
    """, (name, email, position))

    conn.commit()
    conn.close()


def update_investigator(investigator_id, name, email, position):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE INVESTIGATOR
        SET investigatorName = ?,
            email = ?,
            position = ?
        WHERE InvestigatorID = ?
    """, (name, email, position, investigator_id))

    conn.commit()
    conn.close()


def delete_investigator(investigator_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM INVESTIGATOR
        WHERE InvestigatorID = ?
    """, (investigator_id,))

    conn.commit()
    conn.close()


# =====================================
# FRAUD CASE CRUD
# =====================================

def get_all_cases():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM FRAUD_CASE
        ORDER BY CaseID
    """)

    result = fetch_all(cursor)

    conn.close()
    return result


def get_case_by_id(case_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM FRAUD_CASE
        WHERE CaseID = ?
    """, (case_id,))

    result = fetch_all(cursor)

    conn.close()
    return result[0] if result else None


def add_case(report_id, investigator_id, staff_id,
             title, description, status,
             start_date, end_date):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO FRAUD_CASE
        (ReportID, InvestigatorID, StaffID,
         caseTitle, caseDescription, caseStatus,
         investigationStartDate, investigationEndDate)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        report_id, investigator_id, staff_id,
        title, description, status,
        start_date, end_date
    ))

    conn.commit()
    conn.close()


def update_case(case_id, report_id, investigator_id,
                staff_id, title, description, status,
                start_date, end_date):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE FRAUD_CASE
        SET ReportID = ?,
            InvestigatorID = ?,
            StaffID = ?,
            caseTitle = ?,
            caseDescription = ?,
            caseStatus = ?,
            investigationStartDate = ?,
            investigationEndDate = ?
        WHERE CaseID = ?
    """, (
        report_id, investigator_id, staff_id,
        title, description, status,
        start_date, end_date, case_id
    ))

    conn.commit()
    conn.close()


def delete_case(case_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM FRAUD_CASE
        WHERE CaseID = ?
    """, (case_id,))

    conn.commit()
    conn.close()


# =====================================
# INVESTIGATION PROGRESS CRUD
# =====================================

def get_all_progress():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM INVESTIGATION_PROGRESS
        ORDER BY ProgressID
    """)

    result = fetch_all(cursor)

    conn.close()
    return result


def get_progress_by_case(case_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM INVESTIGATION_PROGRESS
        WHERE CaseID = ?
        ORDER BY ProgressID
    """, (case_id,))

    result = fetch_all(cursor)

    conn.close()
    return result


def add_progress(case_id, description, progress_date, status):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO INVESTIGATION_PROGRESS
        (CaseID, progressDescription, progressDate, progressStatus)
        VALUES (?, ?, ?, ?)
    """, (case_id, description, progress_date, status))

    conn.commit()
    conn.close()


def update_progress(progress_id, case_id, description,
                    progress_date, status):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE INVESTIGATION_PROGRESS
        SET CaseID = ?,
            progressDescription = ?,
            progressDate = ?,
            progressStatus = ?
        WHERE ProgressID = ?
    """, (
        case_id, description,
        progress_date, status, progress_id
    ))

    conn.commit()
    conn.close()


def delete_progress(progress_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM INVESTIGATION_PROGRESS
        WHERE ProgressID = ?
    """, (progress_id,))

    conn.commit()
    conn.close()