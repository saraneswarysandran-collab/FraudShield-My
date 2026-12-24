from database.oracle_connection import get_oracle_connection

try:
    connection = get_oracle_connection()

    print("Oracle connection successful!")

    cursor = connection.cursor()

    cursor.execute("SELECT SYSDATE FROM DUAL")

    result = cursor.fetchone()

    print("Oracle Database Date:", result[0])

    cursor.close()
    connection.close()

except Exception as error:
    print("Oracle connection failed!")
    print("Error:", error)