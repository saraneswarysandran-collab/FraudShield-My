
import os
import pymssql

from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(BASE_DIR / ".env")


def get_mssql_connection():
    return pymssql.connect(
        server=os.getenv("MSSQL_HOST"),
        port=os.getenv("MSSQL_PORT", "1433"),
        database=os.getenv("MSSQL_DATABASE"),
        user=os.getenv("MSSQL_USER"),
        password=os.getenv("MSSQL_PASSWORD"),
        login_timeout=5,
        timeout=10,
        as_dict=True
    )
