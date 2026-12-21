from backend.database.sqlserver_connection import get_connection


# =====================================
# GET ALL FRAUD CASES
# =====================================

def get_all_cases():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            fc.CaseID,
            fc.ReportID,
            fc.InvestigatorID,
            fc.StaffID,
            fc.caseTitle,
            fc.caseDescription,
            fc.caseStatus,
            fc.investigationStartDate,
            fc.investigationEndDate,
            i.investigatorName
        FROM FRAUD_CASE fc
        LEFT JOIN INVESTIGATOR i
            ON fc.InvestigatorID = i.InvestigatorID
        ORDER BY fc.CaseID
    """)

    columns = [column[0] for column in cursor.description]
    cases = [
        dict(zip(columns, row))
        for row in cursor.fetchall()
    ]

    conn.close()
    return cases


# =====================================
# GET CASE BY ID
# =====================================

def get_case_by_id(case_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            fc.CaseID,
            fc.ReportID,
            fc.InvestigatorID,
            fc.StaffID,
            fc.caseTitle,
            fc.caseDescription,
            fc.caseStatus,
            fc.investigationStartDate,
            fc.investigationEndDate,
            i.investigatorName
        FROM FRAUD_CASE fc
        LEFT JOIN INVESTIGATOR i
            ON fc.InvestigatorID = i.InvestigatorID
        WHERE fc.CaseID = ?
    """, (case_id,))

    row = cursor.fetchone()

    if row:
        columns = [column[0] for column in cursor.description]
        result = dict(zip(columns, row))
    else:
        result = None

    conn.close()
    return result


# =====================================
# GET INVESTIGATION PROGRESS
# =====================================

def get_all_progress():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            ip.ProgressID,
            ip.CaseID,
            ip.progressDescription,
            ip.progressDate,
            ip.progressStatus,
            i.investigatorName
        FROM INVESTIGATION_PROGRESS ip
        LEFT JOIN FRAUD_CASE fc
            ON ip.CaseID = fc.CaseID
        LEFT JOIN INVESTIGATOR i
            ON fc.InvestigatorID = i.InvestigatorID
        ORDER BY ip.ProgressID
    """)

    columns = [column[0] for column in cursor.description]

    progress = [
        dict(zip(columns, row))
        for row in cursor.fetchall()
    ]

    conn.close()
    return progress

# =====================================
# CREATE FRAUD CASE
# =====================================

def create_case(data):
    conn = get_connection()
    cursor = conn.cursor()

    try:
        # Generate new CaseID safely
        cursor.execute("""
            SELECT ISNULL(MAX(CaseID), 0) + 1
            FROM FRAUD_CASE WITH (TABLOCKX, HOLDLOCK)
        """)

        case_id = cursor.fetchone()[0]

        # Insert new case
        cursor.execute("""
            INSERT INTO FRAUD_CASE (
                CaseID,
                ReportID,
                InvestigatorID,
                StaffID,
                caseTitle,
                caseDescription,
                caseStatus,
                investigationStartDate,
                investigationEndDate
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            data["ReportID"],
            data["InvestigatorID"],
            data["StaffID"],
            data["caseTitle"],
            data.get("caseDescription"),
            data.get("caseStatus"),
            data.get("investigationStartDate"),
            data.get("investigationEndDate")
        ))

        conn.commit()

        return {
            "CaseID": case_id,
            "message": "Case created successfully"
        }

    except Exception:
        conn.rollback()
        raise

    finally:
        cursor.close()
        conn.close()
# =====================================
# UPDATE FRAUD CASE
# =====================================

def update_case(case_id, data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE FRAUD_CASE
        SET
            ReportID = ?,
            InvestigatorID = ?,
            StaffID = ?,
            caseTitle = ?,
            caseDescription = ?,
            caseStatus = ?,
            investigationStartDate = ?,
            investigationEndDate = ?
        WHERE CaseID = ?
    """, (
        data["ReportID"],
        data["InvestigatorID"],
        data["StaffID"],
        data["caseTitle"],
        data.get("caseDescription"),
        data.get("caseStatus"),
        data.get("investigationStartDate"),
        data.get("investigationEndDate"),
        case_id
    ))

    updated = cursor.rowcount
    conn.commit()
    conn.close()

    return updated > 0


# =====================================
# DELETE FRAUD CASE
# =====================================

def delete_case(case_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM FRAUD_CASE
        WHERE CaseID = ?
    """, (case_id,))

    deleted = cursor.rowcount
    conn.commit()
    conn.close()

    return deleted > 0

# =====================================
# GET ALL INVESTIGATORS
# =====================================

def get_all_investigators():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM INVESTIGATOR
        ORDER BY InvestigatorID
    """)

    columns = [column[0] for column in cursor.description]
    investigators = [
        dict(zip(columns, row))
        for row in cursor.fetchall()
    ]

    conn.close()
    return investigators


# =====================================
# GET INVESTIGATOR BY ID
# =====================================

def get_investigator_by_id(investigator_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM INVESTIGATOR
        WHERE InvestigatorID = ?
    """, (investigator_id,))

    row = cursor.fetchone()

    if row:
        columns = [column[0] for column in cursor.description]
        result = dict(zip(columns, row))
    else:
        result = None

    conn.close()
    return result


# =====================================
# CREATE INVESTIGATOR
# =====================================

def create_investigator(data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO INVESTIGATOR (
            investigatorName,
            email,
            position
        )
        OUTPUT INSERTED.InvestigatorID
        VALUES (?, ?, ?)
    """, (
        data["investigatorName"],
        data["email"],
        data["position"]
    ))

    investigator_id = cursor.fetchone()[0]

    conn.commit()
    conn.close()

    return {
        "InvestigatorID": investigator_id,
        "message": "Investigator created successfully"
    }


# =====================================
# UPDATE INVESTIGATOR
# =====================================

def update_investigator(investigator_id, data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE INVESTIGATOR
        SET
            investigatorName = ?,
            email = ?,
            position = ?
        WHERE InvestigatorID = ?
    """, (
        data["investigatorName"],
        data["email"],
        data["position"],
        investigator_id
    ))

    updated = cursor.rowcount

    conn.commit()
    conn.close()

    return updated > 0


# =====================================
# DELETE INVESTIGATOR
# =====================================

def delete_investigator(investigator_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM INVESTIGATOR
        WHERE InvestigatorID = ?
    """, (investigator_id,))

    deleted = cursor.rowcount

    conn.commit()
    conn.close()

    return deleted > 0

# =====================================
# CREATE INVESTIGATION PROGRESS
# =====================================

def create_progress(data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO INVESTIGATION_PROGRESS (
            CaseID,
            progressDescription,
            progressDate,
            progressStatus
        )
        OUTPUT INSERTED.ProgressID
        VALUES (?, ?, ?, ?)
    """, (
        data["CaseID"],
        data["progressDescription"],
        data["progressDate"],
        data["progressStatus"]
    ))

    progress_id = cursor.fetchone()[0]
    conn.commit()
    conn.close()

    return {
        "ProgressID": progress_id,
        "message": "Investigation progress created successfully"
    }


# =====================================
# UPDATE INVESTIGATION PROGRESS
# =====================================

def update_progress(progress_id, data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE INVESTIGATION_PROGRESS
        SET
            CaseID = ?,
            progressDescription = ?,
            progressDate = ?,
            progressStatus = ?
        WHERE ProgressID = ?
    """, (
        data["CaseID"],
        data["progressDescription"],
        data["progressDate"],
        data["progressStatus"],
        progress_id
    ))

    updated = cursor.rowcount
    conn.commit()
    conn.close()

    return updated > 0


# =====================================
# DELETE INVESTIGATION PROGRESS
# =====================================

def delete_progress(progress_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM INVESTIGATION_PROGRESS
        WHERE ProgressID = ?
    """, (progress_id,))

    deleted = cursor.rowcount
    conn.commit()
    conn.close()

    return deleted > 0