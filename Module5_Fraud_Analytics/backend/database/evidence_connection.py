
import os
import psycopg

from pathlib import Path
from dotenv import load_dotenv
from psycopg.rows import dict_row

BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(BASE_DIR / ".env")


def get_evidence_connection():
    return psycopg.connect(
        host=os.getenv("EVIDENCE_DB_HOST"),
        port=int(os.getenv("EVIDENCE_DB_PORT", "5432")),
        dbname=os.getenv("EVIDENCE_DB_NAME"),
        user=os.getenv("EVIDENCE_DB_USER"),
        password=os.getenv("EVIDENCE_DB_PASSWORD"),
        connect_timeout=5,
        row_factory=dict_row
    )
