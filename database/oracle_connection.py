import os
import oracledb
from dotenv import load_dotenv

load_dotenv()

def get_oracle_connection():
    username = os.getenv("ORACLE_USER")
    password = os.getenv("ORACLE_PASSWORD")
    host = os.getenv("ORACLE_HOST")
    port = os.getenv("ORACLE_PORT")
    service = os.getenv("ORACLE_SERVICE")

    dsn = f"{host}:{port}/{service}"

    connection = oracledb.connect(
        user=username,
        password=password,
        dsn=dsn
    )

    return connection