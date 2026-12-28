import os
import secrets

import oracledb

from pathlib import Path
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Form
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from pydantic import BaseModel, EmailStr

from database.oracle_connection import get_oracle_connection
from backend.auth.security import hash_password, verify_password

from backend.database.mysql import get_connection as get_mysql_connection
from backend.database.postgresql import get_connection as get_postgresql_connection
from backend.database.sqlserver import get_connection as get_sqlserver_connection

load_dotenv()


# ==========================================================
# FASTAPI INITIALISATION
# ==========================================================

app = FastAPI(
    title="FraudShieldMY - Fraud Risk and Entity Verification",
    description=(
        "Module 1: Fraud Risk and Entity Verification API "
        "| Developed by Sara"
    ),
    version="1.0.0"
)

# ==========================================================
# SESSION CONFIGURATION
# ==========================================================

app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET"),
    session_cookie="fraudshield_session",
    max_age=3600,
    same_site="lax",
    https_only=False
)

BASE_DIR = Path(__file__).resolve().parent

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

templates = Jinja2Templates(
    directory=str(BASE_DIR / "frontend" / "templates")
)

@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "title": "FraudShieldMY Admin Dashboard"
        }
    )

# ==========================================================
# AUTHENTICATION - LOGIN PAGE
# ==========================================================

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="auth/login.html",
        context={
            "error": None,
            "success": None
        }
    )

# ==========================================================
# AUTHENTICATION - ORACLE LOGIN VERIFICATION
# ==========================================================

@app.post("/login", response_class=HTMLResponse)
def login_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    connection = None
    cursor = None

    try:
        # Connect to Oracle Database
        connection = get_oracle_connection()
        cursor = connection.cursor()

        login_value = username.strip().lower()

        # --------------------------------------------------
        # CHECK PUBLIC USER ACCOUNT
        # --------------------------------------------------

        cursor.execute("""
            SELECT
                USER_ID,
                FULL_NAME,
                USERNAME,
                EMAIL,
                PASSWORD_HASH,
                ACCOUNT_STATUS
            FROM USER_ACCOUNT
            WHERE LOWER(USERNAME) = :login_value
               OR LOWER(EMAIL) = :login_value
        """, {"login_value": login_value})

        user_record = cursor.fetchone()

        # --------------------------------------------------
        # CHECK STAFF ACCOUNT
        # --------------------------------------------------

        cursor.execute("""
            SELECT
                STAFF_ID,
                FULL_NAME,
                USERNAME,
                EMAIL,
                PASSWORD_HASH,
                STAFF_ROLE
            FROM STAFF
            WHERE LOWER(USERNAME) = :login_value
               OR LOWER(EMAIL) = :login_value
        """, {"login_value": login_value})

        staff_record = cursor.fetchone()

        # --------------------------------------------------
        # IDENTIFY ACCOUNT AND VERIFY PASSWORD
        # --------------------------------------------------

        account = None
        account_role = None
        account_id = None
        full_name = None
        account_username = None

        if user_record and staff_record:
            # Avoid ambiguity if both account types share
            # the same username/email.
            return templates.TemplateResponse(
                request=request,
                name="auth/login.html",
                context={
                    "error": "Account identification conflict. Please contact the administrator.",
                    "success": None
                },
                status_code=401
            )

        if user_record:
            if user_record[5] != "ACTIVE":
                return templates.TemplateResponse(
                    request=request,
                    name="auth/login.html",
                    context={
                        "error": "Your account is not active. Please contact the administrator.",
                        "success": None
                    },
                    status_code=403
                )

            account = user_record
            account_role = "USER"
            account_id = user_record[0]
            full_name = user_record[1]
            account_username = user_record[2]

        elif staff_record:
            account = staff_record
            account_role = staff_record[5]
            account_id = staff_record[0]
            full_name = staff_record[1]
            account_username = staff_record[2]

        else:
            return templates.TemplateResponse(
                request=request,
                name="auth/login.html",
                context={
                    "error": "Invalid username/email or password.",
                    "success": None
                },
                status_code=401
            )

        # Verify password using Argon2
        stored_hash = account[4]

        if not stored_hash or not verify_password(password, stored_hash):
            return templates.TemplateResponse(
                request=request,
                name="auth/login.html",
                context={
                    "error": "Invalid username/email or password.",
                    "success": None
                },
                status_code=401
            )

        # --------------------------------------------------
        # CREATE LOGIN SESSION
        # --------------------------------------------------

        request.session.clear()

        request.session["user_id"] = int(account_id)
        request.session["username"] = account_username
        request.session["full_name"] = full_name
        request.session["role"] = account_role

        print(
            f"Successful login: {account_username} | "
            f"Role: {account_role}"
        )

        return RedirectResponse(
            url="/",
            status_code=303
        )

    except oracledb.Error:
        return templates.TemplateResponse(
            request=request,
            name="auth/login.html",
            context={
                "error": "Unable to connect to the database. Please try again.",
                "success": None
            },
            status_code=500
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ==========================================================
# DATABASE CONFIGURATION
# ==========================================================

TABLES = {
    # MODULE 1 - USER MANAGEMENT & FRAUD RISK
    "users": "USER_ACCOUNT",
    "staff": "STAFF",
    "suspicious": "SUSPICIOUS",
    "verification_requests": "VERIFICATION_REQUEST",

    # MODULE 4 - EVIDENCE MANAGEMENT
    "evidence_types": "EVIDENCE_TYPE",
    "evidence": "EVIDENCE"
}


def get_connection():
    try:
        return get_oracle_connection()
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Database connection failed: {str(error)}"
        )


def serialize_value(value):
    """Convert Oracle values into JSON-compatible values."""

    if isinstance(value, (datetime, date)):
        return value.isoformat()

    if isinstance(value, Decimal):
        return float(value)

    return value


def serialize_row(columns, row):
    return {
        column.lower(): serialize_value(value)
        for column, value in zip(columns, row)
    }


# ==========================================================
# TABLE METADATA
# ==========================================================

def get_table_metadata(cursor, table_name):
    """
    Retrieve actual column names and primary key
    from the current Oracle schema.
    """

    cursor.execute("""
        SELECT COLUMN_NAME
        FROM USER_TAB_COLUMNS
        WHERE TABLE_NAME = :table_name
        ORDER BY COLUMN_ID
    """, {"table_name": table_name})

    columns = [row[0] for row in cursor.fetchall()]

    if not columns:
        raise HTTPException(
            status_code=404,
            detail=f"Table {table_name} was not found."
        )

    cursor.execute("""
        SELECT column_name
        FROM USER_CONS_COLUMNS
        WHERE table_name = :table_name
        AND constraint_name = (
            SELECT constraint_name
            FROM USER_CONSTRAINTS
            WHERE table_name = :table_name
            AND constraint_type = 'P'
        )
        ORDER BY position
    """, {"table_name": table_name})

    primary_keys = [row[0] for row in cursor.fetchall()]

    if len(primary_keys) != 1:
        raise HTTPException(
            status_code=500,
            detail=(
                f"{table_name} must have exactly one primary key "
                "for these CRUD endpoints."
            )
        )

    return columns, primary_keys[0]


# ==========================================================
# ALL DATABASES HEALTH CHECK
# ==========================================================

@app.get("/db/health/all", tags=["Database"])
def all_databases_health():

    databases = {
        "Oracle": (
            get_oracle_connection,
            "SELECT 1 FROM DUAL"
        ),
        "MySQL": (
            get_mysql_connection,
            "SELECT 1"
        ),
        "PostgreSQL": (
            get_postgresql_connection,
            "SELECT 1"
        ),
        "SQL Server": (
            get_sqlserver_connection,
            "SELECT 1"
        )
    }

    results = {}

    for database_name, (connection_function, query) in databases.items():

        connection = None
        cursor = None

        try:
            connection = connection_function()
            cursor = connection.cursor()
            cursor.execute(query)

            results[database_name] = {
                "status": "Connected",
                "message": "Database connection successful"
            }

        except Exception as error:
            results[database_name] = {
                "status": "Disconnected",
                "message": str(error)
            }

        finally:
            if cursor:
                cursor.close()

            if connection:
                connection.close()

    connected_count = sum(
        1 for result in results.values()
        if result["status"] == "Connected"
    )

    return {
        "overall_status": (
            "All Connected"
            if connected_count == 4
            else "Partial Connection"
        ),
        "connected_databases": connected_count,
        "total_databases": 4,
        "databases": results
    }

# ==========================================================
# VIEW ALL MODULE 1 TABLES
# ==========================================================

@app.get("/tables", tags=["Database"])
def get_tables():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT TABLE_NAME
            FROM USER_TABLES
            WHERE TABLE_NAME IN (
             'USER_ACCOUNT',
            'STAFF',
            'SUSPICIOUS',
             'VERIFICATION_REQUEST',
             'EVIDENCE_TYPE',
             'EVIDENCE'
            )
            ORDER BY TABLE_NAME
        """)

        tables = [row[0] for row in cursor.fetchall()]

        return {
            "total_tables": len(tables),
            "tables": tables
        }

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ==========================================================
# GENERIC CRUD FUNCTIONS
# ==========================================================

def get_all_records(table_name):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        columns, primary_key = get_table_metadata(
            cursor, table_name
        )

        column_sql = ", ".join(columns)

        cursor.execute(
            f"SELECT {column_sql} FROM {table_name} "
            f"ORDER BY {primary_key}"
        )

        rows = cursor.fetchall()

        records = [
            serialize_row(columns, row)
            for row in rows
        ]

        return {
            "table": table_name,
            "total_records": len(records),
            "records": records
        }

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Unable to retrieve records: {str(error)}"
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


def get_record_by_id(table_name, record_id):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        columns, primary_key = get_table_metadata(
            cursor, table_name
        )

        column_sql = ", ".join(columns)

        cursor.execute(
            f"""
            SELECT {column_sql}
            FROM {table_name}
            WHERE {primary_key} = :record_id
            """,
            {"record_id": record_id}
        )

        row = cursor.fetchone()

        if not row:
            raise HTTPException(
                status_code=404,
                detail="Record not found."
            )

        return serialize_row(columns, row)

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Unable to retrieve record: {str(error)}"
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


def create_record(table_name, data):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        columns, primary_key = get_table_metadata(
            cursor, table_name
        )

        # Oracle column names are uppercase
        valid_columns = {column.upper() for column in columns}

        if not data:
            raise HTTPException(
                status_code=400,
                detail="No data provided."
            )

        # Convert submitted field names to uppercase FIRST
        insert_data = {
            key.upper(): value
            for key, value in data.items()
        }

        # Now validate the uppercase field names
        invalid_fields = set(insert_data.keys()) - valid_columns

        if invalid_fields:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid fields: {sorted(invalid_fields)}"
            )

        column_names = list(insert_data.keys())

        columns_sql = ", ".join(column_names)

        values_sql = ", ".join(
            f":{column}" for column in column_names
        )

        cursor.execute(
            f"""
            INSERT INTO {table_name} ({columns_sql})
            VALUES ({values_sql})
            """,
            insert_data
        )

        connection.commit()

        return {
            "message": f"{table_name} record created successfully!",
            "submitted_fields": column_names
        }

    except HTTPException:
        if connection:
            connection.rollback()
        raise

    except Exception as error:
        if connection:
            connection.rollback()

        error_message = str(error)

        if "ORA-00001" in error_message:
            raise HTTPException(
                status_code=409,
                detail="A duplicate record or unique value exists."
            )

        raise HTTPException(
            status_code=500,
            detail=f"Unable to create record: {error_message}"
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


def update_record(table_name, record_id, data):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        columns, primary_key = get_table_metadata(
            cursor, table_name
        )

        # Normalise Oracle column names
        valid_columns = {column.upper() for column in columns}
        primary_key = primary_key.upper()

        if not data:
            raise HTTPException(
                status_code=400,
                detail="No update information provided."
            )

        # Normalise incoming field names
        update_data = {
            key.upper(): value
            for key, value in data.items()
        }

        invalid_fields = set(update_data.keys()) - valid_columns

        if invalid_fields:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid fields: {sorted(invalid_fields)}"
            )

        # Do not allow primary key updates
        update_data.pop(primary_key, None)

        if not update_data:
            raise HTTPException(
                status_code=400,
                detail="No valid fields to update."
            )

        assignments = ", ".join(
            f"{column} = :{column}"
            for column in update_data
        )

        update_data["RECORD_ID"] = record_id

        cursor.execute(
            f"""
            UPDATE {table_name}
            SET {assignments}
            WHERE {primary_key} = :RECORD_ID
            """,
            update_data
        )

        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Record not found."
            )

        connection.commit()

        return {
            "message": f"{table_name} record updated successfully!",
            "record_id": record_id
        }

    except HTTPException:
        if connection:
            connection.rollback()
        raise

    except Exception as error:
        if connection:
            connection.rollback()

        raise HTTPException(
            status_code=500,
            detail=f"Unable to update record: {str(error)}"
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()

def delete_record(table_name, record_id):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        columns, primary_key = get_table_metadata(
            cursor, table_name
        )

        cursor.execute(
            f"""
            DELETE FROM {table_name}
            WHERE {primary_key} = :record_id
            """,
            {"record_id": record_id}
        )

        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Record not found."
            )

        connection.commit()

        return {
            "message": f"{table_name} record deleted successfully!",
            "record_id": record_id
        }

    except HTTPException:
        if connection:
            connection.rollback()
        raise

    except Exception as error:
        if connection:
            connection.rollback()

        if "ORA-02292" in str(error):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot delete this record because "
                    "related records exist."
                )
            )

        raise HTTPException(
            status_code=500,
            detail=f"Unable to delete record: {str(error)}"
        )

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ==========================================================
# USER ACCOUNT CRUD
# ==========================================================

class UserCreate(BaseModel):
    full_name: str
    username: str
    email: EmailStr
    password_hash: str
    phone_number: str | None = None


class UserUpdate(BaseModel):
    full_name: str | None = None
    username: str | None = None
    email: EmailStr | None = None
    phone_number: str | None = None
    account_status: str | None = None


@app.get("/users", tags=["User Management"])
def get_users():
    return get_all_records(TABLES["users"])


@app.get("/users/{user_id}", tags=["User Management"])
def get_user(user_id: int):
    return get_record_by_id(TABLES["users"], user_id)


@app.post("/users", status_code=201, tags=["User Management"])
def create_user(user: UserCreate):
    return create_record(
        TABLES["users"],
        user.model_dump()
    )


@app.put("/users/{user_id}", tags=["User Management"])
def update_user(user_id: int, user: UserUpdate):

    return update_record(
        TABLES["users"],
        user_id,
        user.model_dump(exclude_unset=True, exclude_none=True)
    )


@app.delete("/users/{user_id}", tags=["User Management"])
def delete_user(user_id: int):
    return delete_record(TABLES["users"], user_id)


# ==========================================================
# STAFF CRUD
# ==========================================================

@app.get("/staff", tags=["Staff Management"])
def get_staff():
    return get_all_records(TABLES["staff"])


@app.get("/staff/{staff_id}", tags=["Staff Management"])
def get_staff_member(staff_id: int):
    return get_record_by_id(TABLES["staff"], staff_id)


@app.post("/staff", status_code=201, tags=["Staff Management"])
def create_staff(staff: dict[str, Any]):
    return create_record(TABLES["staff"], staff)


@app.put("/staff/{staff_id}", tags=["Staff Management"])
def update_staff(staff_id: int, staff: dict[str, Any]):
    return update_record(TABLES["staff"], staff_id, staff)


@app.delete("/staff/{staff_id}", tags=["Staff Management"])
def delete_staff(staff_id: int):
    return delete_record(TABLES["staff"], staff_id)


# ==========================================================
# SUSPICIOUS ENTITY CRUD
# ==========================================================

@app.get("/suspicious", tags=["Suspicious Entity Management"])
def get_suspicious():
    return get_all_records(TABLES["suspicious"])


@app.get("/suspicious/{suspicious_id}", tags=["Suspicious Entity Management"])
def get_suspicious_entity(suspicious_id: int):
    return get_record_by_id(
        TABLES["suspicious"], suspicious_id
    )


@app.post("/suspicious", status_code=201, tags=["Suspicious Entity Management"])
def create_suspicious(suspicious: dict[str, Any]):
    return create_record(
        TABLES["suspicious"], suspicious
    )


@app.put("/suspicious/{suspicious_id}", tags=["Suspicious Entity Management"])
def update_suspicious(suspicious_id: int, suspicious: dict[str, Any]):
    return update_record(
        TABLES["suspicious"], suspicious_id, suspicious
    )


@app.delete("/suspicious/{suspicious_id}", tags=["Suspicious Entity Management"])
def delete_suspicious(suspicious_id: int):
    return delete_record(
        TABLES["suspicious"], suspicious_id
    )


# ==========================================================
# VERIFICATION REQUEST CRUD
# ==========================================================

@app.get("/verification-requests", tags=["Verification Requests"])
def get_verification_requests():
    return get_all_records(TABLES["verification_requests"])


@app.get(
    "/verification-requests/{request_id}",
    tags=["Verification Requests"]
)
def get_verification_request(request_id: int):
    return get_record_by_id(
        TABLES["verification_requests"], request_id
    )


@app.post(
    "/verification-requests",
    status_code=201,
    tags=["Verification Requests"]
)
def create_verification_request(request: dict[str, Any]):
    return create_record(
        TABLES["verification_requests"], request
    )


@app.put(
    "/verification-requests/{request_id}",
    tags=["Verification Requests"]
)
def update_verification_request(
    request_id: int,
    request: dict[str, Any]
):
    return update_record(
        TABLES["verification_requests"],
        request_id,
        request
    )


@app.delete(
    "/verification-requests/{request_id}",
    tags=["Verification Requests"]
)
def delete_verification_request(request_id: int):
    return delete_record(
        TABLES["verification_requests"], request_id
    )


# ==========================================================
# MODULE 4 - EVIDENCE TYPE CRUD
# ==========================================================

@app.get("/evidence-types", tags=["Evidence Management"])
def get_evidence_types():
    return get_all_records(TABLES["evidence_types"])


@app.get("/evidence-types/{evidence_type_id}", tags=["Evidence Management"])
def get_evidence_type(evidence_type_id: int):
    return get_record_by_id(
        TABLES["evidence_types"], evidence_type_id
    )


@app.post("/evidence-types", status_code=201, tags=["Evidence Management"])
def create_evidence_type(data: dict[str, Any]):
    return create_record(
        TABLES["evidence_types"], data
    )


@app.put("/evidence-types/{evidence_type_id}", tags=["Evidence Management"])
def update_evidence_type(evidence_type_id: int, data: dict[str, Any]):
    return update_record(
        TABLES["evidence_types"], evidence_type_id, data
    )


@app.delete("/evidence-types/{evidence_type_id}", tags=["Evidence Management"])
def delete_evidence_type(evidence_type_id: int):
    return delete_record(
        TABLES["evidence_types"], evidence_type_id
    )


# ==========================================================
# MODULE 4 - EVIDENCE CRUD
# ==========================================================

@app.get("/evidence", tags=["Evidence Management"])
def get_evidence():
    return get_all_records(TABLES["evidence"])


@app.get("/evidence/{evidence_id}", tags=["Evidence Management"])
def get_evidence_by_id(evidence_id: int):
    return get_record_by_id(
        TABLES["evidence"], evidence_id
    )


@app.post("/evidence", status_code=201, tags=["Evidence Management"])
def create_evidence(data: dict[str, Any]):
    return create_record(
        TABLES["evidence"], data
    )


@app.put("/evidence/{evidence_id}", tags=["Evidence Management"])
def update_evidence(evidence_id: int, data: dict[str, Any]):
    return update_record(
        TABLES["evidence"], evidence_id, data
    )


@app.delete("/evidence/{evidence_id}", tags=["Evidence Management"])
def delete_evidence(evidence_id: int):
    return delete_record(
        TABLES["evidence"], evidence_id
    )