from database.oracle_connection import get_oracle_connection


def get_connection():
    """Connect to Sara's Oracle database."""
    return get_oracle_connection()