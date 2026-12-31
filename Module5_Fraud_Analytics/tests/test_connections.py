import pytest

from backend.database.postgresql import get_connection as get_postgres
from backend.database.mysql import get_connection as get_mysql
from backend.database.oracle import get_connection as get_oracle
from backend.database.sqlserver import get_connection as get_sqlserver


def test_postgresql_connection():
    with get_postgres() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT current_database()")
            assert cursor.fetchone()[0]


def test_mysql_connection():
    with get_mysql() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT DATABASE()")
            assert cursor.fetchone()[0]


def test_oracle_connection():
    with get_oracle() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT SYS_CONTEXT('USERENV', 'DB_NAME') FROM DUAL")
            assert cursor.fetchone()[0]


def test_sqlserver_connection():
    with get_sqlserver() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT DB_NAME()")
        assert cursor.fetchone()[0]
        cursor.close()