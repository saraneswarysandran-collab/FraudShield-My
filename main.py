from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    require_api_roles,
)
from backend.core.config import BASE_DIR, get_session_secret
from backend.core.db_utils import oracle_cursor
from backend.database.mysql import get_connection as get_mysql_connection
from backend.database.postgresql import get_connection as get_postgresql_connection
from backend.database.sqlserver import get_connection as get_sqlserver_connection
from backend.routers import ai as ai_router
from backend.routers import auth as auth_router
from backend.routers import evidence as evidence_router
from backend.routers import module3 as module3_router
from backend.routers import module2 as module2_router
from backend.routers import module5 as module5_router
from backend.routers import notifications as notifications_router
from backend.routers import pages as pages_router
from backend.routers import staff as staff_router
from backend.routers import suspicious as suspicious_router
from backend.routers import users as users_router
from backend.routers import verification as verification_router
from backend.services.notification_events import notify_db_health_failure
from database.oracle_connection import get_oracle_connection

# ==========================================================
# FASTAPI INITIALISATION
# ==========================================================

app = FastAPI(
    title="FraudShieldMY - User Management, Fraud Risk & Evidence API",
    description=(
        "Module 1: User Management & Fraud Risk (Sara) | "
        "Module 4: Evidence Management (Idham) | "
        "Integrated with the four-database FraudShieldMY architecture."
    ),
    version="2.0.0",
)

# ==========================================================
# SECURITY HEADERS MIDDLEWARE
# ==========================================================

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


# ==========================================================
# SESSION CONFIGURATION
# ==========================================================

app.add_middleware(
    SessionMiddleware,
    secret_key=get_session_secret(),
    session_cookie="fraudshield_session",
    max_age=3600,
    same_site="lax",
    https_only=False,
)

# Isolated teammate module static assets (mounted BEFORE /static so Starlette matches them first)
app.mount(
    "/static/module3",
    StaticFiles(directory=Path(BASE_DIR) / "Module3_Case_Investigation" / "static"),
    name="module3_static",
)
app.mount(
    "/static/module5",
    StaticFiles(directory=Path(BASE_DIR) / "Module5_Fraud_Analytics" / "static"),
    name="module5_static",
)

# Static assets only (private evidence uploads are never mounted publicly)
app.mount(
    "/static",
    StaticFiles(directory=Path(BASE_DIR) / "static"),
    name="static",
)

# ==========================================================
# INCLUDE ROUTERS
# ==========================================================

app.include_router(pages_router.router)
app.include_router(auth_router.router)
app.include_router(users_router.router)
app.include_router(staff_router.router)
app.include_router(suspicious_router.router)
app.include_router(verification_router.router)
app.include_router(evidence_router.router)
app.include_router(module2_router.router)
app.include_router(module3_router.router)
app.include_router(module5_router.router)
app.include_router(notifications_router.router)
app.include_router(ai_router.router)



# ==========================================================
# ALL DATABASES HEALTH CHECK
# ==========================================================

@app.get("/db/health/all", tags=["Database"])
def all_databases_health():
    databases = {
        "Oracle": (get_oracle_connection, "SELECT 1 FROM DUAL"),
        "MySQL": (get_mysql_connection, "SELECT 1"),
        "PostgreSQL": (get_postgresql_connection, "SELECT 1"),
        "SQL Server": (get_sqlserver_connection, "SELECT 1"),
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
                "message": "Database connection successful",
            }
        except Exception as error:
            err_type = type(error).__name__
            results[database_name] = {
                "status": "Disconnected",
                "message": f"Unable to connect ({err_type})",
            }
            if database_name != "PostgreSQL":
                notify_db_health_failure(database_name, err_type)
        finally:
            if cursor:
                try:
                    cursor.close()
                except Exception:
                    pass
            if connection:
                try:
                    connection.close()
                except Exception:
                    pass

    connected_count = sum(
        1 for result in results.values()
        if result["status"] == "Connected"
    )

    return {
        "overall_status": (
            "All Connected" if connected_count == 4 else "Partial Connection"
        ),
        "connected_databases": connected_count,
        "total_databases": 4,
        "databases": results,
    }


# ==========================================================
# VIEW MODULE 1 & MODULE 4 ORACLE TABLES
# ==========================================================

@app.get("/tables", tags=["Database"])
def get_tables(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    with oracle_cursor() as (_, cursor):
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
        "tables": tables,
    }
