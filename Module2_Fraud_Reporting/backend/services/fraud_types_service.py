from backend.database.mysql_connection import get_connection


# CREATE - Add fraud category
def create_fraud_type(data):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO FRAUD_TYPE (type_name, description)
                VALUES (%s, %s)
            """, (data.type_name, data.description))

            fraud_type_id = cursor.lastrowid

        conn.commit()
        return fraud_type_id

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# READ - Get all fraud categories
def get_all_fraud_types():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT *
                FROM FRAUD_TYPE
                ORDER BY fraud_type_id
            """)
            return cursor.fetchall()

    finally:
        conn.close()


# READ - Get fraud category by ID
def get_fraud_type(fraud_type_id: int):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT *
                FROM FRAUD_TYPE
                WHERE fraud_type_id = %s
            """, (fraud_type_id,))
            return cursor.fetchone()

    finally:
        conn.close()


# UPDATE - Edit fraud category
def update_fraud_type(fraud_type_id: int, data):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE FRAUD_TYPE
                SET type_name = %s,
                    description = %s
                WHERE fraud_type_id = %s
            """, (
                data.type_name,
                data.description,
                fraud_type_id
            ))

            affected = cursor.rowcount

        conn.commit()
        return affected

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# DELETE - Delete fraud category
def delete_fraud_type(fraud_type_id: int):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                DELETE FROM FRAUD_TYPE
                WHERE fraud_type_id = %s
            """, (fraud_type_id,))

            affected = cursor.rowcount

        conn.commit()
        return affected

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()