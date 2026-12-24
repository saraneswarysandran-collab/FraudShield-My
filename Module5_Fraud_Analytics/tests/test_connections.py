from contextlib import closing

from backend.database.postgresql_connection import get_connection
from backend.database.mysql_connection import get_mysql_connection
from backend.database.oracle_connection import get_oracle_connection
from backend.database.mssql_connection import get_mssql_connection


def test_database(name, connection_function, query):
    print(f"\nTesting {name}...")

    try:
        with closing(connection_function()) as conn:
            with closing(conn.cursor()) as cursor:
                cursor.execute(query)
                result = cursor.fetchone()

                print("Status: CONNECTED")
                print("Database:", result)

                return True

    except Exception as error:
        print("Status: FAILED")
        print("Error type:", type(error).__name__)
        return False


if __name__ == "__main__":

    print("=" * 50)
    print("FRAUDSHIELDMY DATABASE CONNECTION TEST")
    print("=" * 50)

    databases = [
        (
            "Module 5 - PostgreSQL (Local)",
            get_connection,
            "SELECT current_database() AS database_name"
        ),
        (
            "Module 1 - Oracle (Sara)",
            get_oracle_connection,
            "SELECT SYS_CONTEXT('USERENV', 'DB_NAME') AS database_name FROM DUAL"
        ),
        (
            "Module 2 - MySQL (Adlina)",
            get_mysql_connection,
            "SELECT DATABASE() AS database_name"
        ),
        (
            "Module 3 - SQL Server (Syu)",
            get_mssql_connection,
            "SELECT DB_NAME() AS database_name"
        )
    ]

    results = []

    for name, connection_function, query in databases:
        result = test_database(
            name,
            connection_function,
            query
        )

        results.append((name, result))

    print("\n" + "=" * 50)
    print("CONNECTION SUMMARY")
    print("=" * 50)

    for name, result in results:
        status = "CONNECTED" if result else "FAILED"
        print(f"{name}: {status}")

    print("Module 4 - PostgreSQL (Idham): SKIPPED")

    successful = sum(result for _, result in results)

    print(f"\nSuccessful connections: {successful}/{len(databases)}")