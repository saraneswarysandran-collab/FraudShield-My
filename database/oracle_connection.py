import os
from pathlib import Path
import oracledb
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[1]
load_dotenv(BASE_DIR / ".env")


def get_oracle_connection():
    username = os.getenv("ORACLE_USER")
    password = os.getenv("ORACLE_PASSWORD")
    host = os.getenv("ORACLE_HOST")
    port = os.getenv("ORACLE_PORT", "1521")
    service = os.getenv("ORACLE_SERVICE")

    if not all([username, password, host, service]):
        raise RuntimeError(
            "Oracle database environment variables are incomplete. "
            "Check ORACLE_USER, ORACLE_PASSWORD, ORACLE_HOST, ORACLE_PORT, and ORACLE_SERVICE in .env."
        )

    dsn = f"{host}:{port}/{service}"

    connection = oracledb.connect(
        user=username,
        password=password,
        dsn=dsn,
        tcp_connect_timeout=5
    )

    return connection
