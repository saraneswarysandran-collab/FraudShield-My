# FraudShieldMY

## Online Scam Reporting, Verification and Evidence Management System

FraudShieldMY is a centralised Malaysian anti-scam platform developed at **Universiti Teknikal Malaysia Melaka (UTeM)** using a distributed four-database architecture.

### Project Modules

| Module | Scope | Owner | Database |
|---|---|---|---|
| **Module 1** | User Management & Fraud Risk | Sara | **Oracle Database** |
| Module 2 | Fraud Incident Reporting | Adlina | MySQL |
| Module 3 | Case & Investigation Management | Syu | Microsoft SQL Server |
| **Module 4** | Evidence Management | Idham | **Oracle Database** |
| Module 5 | Fraud Analytics & Alert Management | Airel | PostgreSQL |

> **Scope note:** This application extends and secures **Module 1** and **Module 4** on Oracle without modifying teammate modules (`Module3_Case_Investigation/`, `Module5_Fraud_Analytics/`) or creating cross-database foreign keys.

---

## Key Features (Module 1 & Module 4)

### Authentication & Role-Based Access Control (RBAC)
- Three roles: `USER`, `INVESTIGATOR`, and `ADMIN`
- Separate login and registration portals:
  - Public User: `/login`, `/register`
  - Investigator / Staff: `/investigator/login`, `/investigator/register` (invite code required)
  - Administrator: `/admin/login`, `/admin/register` (admin authorisation code required)
  - Legacy alias `/staff/register` redirects to `/investigator/register`
- Server-side **Argon2id** password hashing (`backend/auth/security.py`); `PASSWORD_HASH` is never exposed in API responses
- Backend RBAC enforcement on both API endpoints and HTML pages
- Self-service profile management (`/profile`) and secure password change

### Module 1 – User Management & Fraud Risk
- User CRUD, search, filter, activate/deactivate/suspend (`USER_ACCOUNT`)
- Staff CRUD, search, filter by role (`STAFF` – `ADMIN`, `INVESTIGATOR`)
- Suspicious entity CRUD, search, filter by type/risk/status (`SUSPICIOUS`)
  - Supports atomic creation of a linked `VERIFICATION_REQUEST` + `SUSPICIOUS` record (preserving the 1-to-1 Oracle schema)
  - Public `USER` accounts can only search `VERIFIED` entities
- Verification request submission, review, status updates, search, and filter (`VERIFICATION_REQUEST`)
  - Cross-database logical `REPORT_ID` check against Adlina's MySQL `FRAUD_REPORT` when reachable (graceful fallback when offline)

### Module 4 – Evidence Management
- Evidence Type CRUD, search, and linked-evidence count (`EVIDENCE_TYPE`)
- Evidence Record CRUD, search, filter by name, type, and `REPORT_ID` (`EVIDENCE`)
- Secure file uploads (`/api/evidence/upload`, `/api/evidence/{id}/file`):
  - Extension allowlist, size limit (default 10 MB), empty-file rejection, basic magic-byte signature validation
  - Stored privately outside `/static` (`uploads/evidence/`) using UUID filenames
  - Only the generated storage key is stored in `EVIDENCE.EVIDENCE_FILE_PATH`
  - Role-protected downloads (`/api/evidence/{id}/download`) with `X-Content-Type-Options: nosniff`

---

## Technologies

- **Backend:** Python, FastAPI, Pydantic v2, Starlette Sessions, Argon2id (`argon2-cffi`)
- **Frontend:** Jinja2 templates, HTML, CSS, JavaScript, Lucide icons
- **Databases:** Oracle (`oracledb`), MySQL (`PyMySQL`), SQL Server (`pyodbc`), PostgreSQL (`psycopg`)

---

## Installation & Setup

### 1. Create / Activate a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and fill in your real credentials:

```bash
cp .env.example .env
```

Generate a strong `SESSION_SECRET`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Important environment variables:
- `SESSION_SECRET` – random secret key for signed session cookies
- `INVESTIGATOR_REGISTRATION_CODE` – invite code required on `/investigator/register`
- `ADMIN_REGISTRATION_CODE` – authorisation code required on `/admin/register`
- `ORACLE_HOST`, `ORACLE_PORT`, `ORACLE_SERVICE`, `ORACLE_USER`, `ORACLE_PASSWORD`
- `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE` (optional for live `REPORT_ID` checks)
- `POSTGRES_*`, `SQLSERVER_*` (used by `/db/health/all` and teammate modules)
- `EVIDENCE_MAX_FILE_SIZE_MB` (optional, default `10`)
- `EVIDENCE_UPLOAD_DIR` (optional, default `uploads/evidence`)

> **Never commit `.env`, `.venv/`, or `uploads/` to GitHub.** All three are excluded in `.gitignore`.

---

## Running the Application

```bash
uvicorn main:app --reload
```

Open:
- Landing Page: `http://127.0.0.1:8000/`
- User Login / Register: `http://127.0.0.1:8000/login` · `/register`
- Investigator Login / Register: `http://127.0.0.1:8000/investigator/login` · `/investigator/register`
- Admin Login / Register: `http://127.0.0.1:8000/admin/login` · `/admin/register`
- Swagger API Docs: `http://127.0.0.1:8000/docs`
- All Databases Health Check: `http://127.0.0.1:8000/db/health/all`
- Module 3 – Case & Investigation (Demo Mode, Admin/Investigator):
  - `http://127.0.0.1:8000/module3/cases`
  - `http://127.0.0.1:8000/module3/cases/new`
  - `http://127.0.0.1:8000/module3/cases/FC001`
  - `http://127.0.0.1:8000/module3/investigation-progress`
- Module 5 – Fraud Analytics & Alerts (Demo Mode, Admin/Investigator):
  - `http://127.0.0.1:8000/module5/analytics`
  - `http://127.0.0.1:8000/module5/fraud-analysis`
  - `http://127.0.0.1:8000/module5/notifications`

### Switching Module 3 & Module 5 Data Modes

Both teammate modules are integrated through non-destructive adapters (`backend/services/module3_adapter.py`, `backend/services/module5_adapter.py`), leaving `Module3_Case_Investigation/` and `Module5_Fraud_Analytics/` untouched.

Control data source in `.env`:
- `MODULE3_DATA_MODE=demo` (default) | `auto` (live SQL Server with demo fallback) | `live`
- `MODULE5_DATA_MODE=demo` (default) | `auto` (live MySQL/PostgreSQL with demo fallback) | `live`

---

## Database Schema & Sample Data

- Schema documentation (read-only): `database/schema/oracle_schema_reference.sql`
- Fictional Malaysian sample data reference: `database/sample_data/seed_oracle_demo.sql`
- Safe Python seeding script (**dry run by default**):

```bash
# Preview what would be inserted (no database changes)
python database/sample_data/seed_oracle_demo.py

# Explicitly apply fictional demo records after approval
python database/sample_data/seed_oracle_demo.py --apply --demo-password YourTempPassword1
```

Sample data uses only fictional Malaysian names, phone numbers, bank accounts, emails, and demo domains.

---

## Running Tests

The automated test suite uses mocked database connections so live Oracle records are never modified:

```bash
python tests/test_app.py
```

---

## Architecture Notes & Known Limitations

- **`VERIFICATION_REQUEST` ownership for public users:** The existing Oracle `VERIFICATION_REQUEST` table does not have a `USER_ID` column. Because the schema is preserved unchanged, public `USER` accounts can submit verification requests and view requests submitted during their current session, while `INVESTIGATOR` and `ADMIN` accounts manage the full queue.
- **`STAFF` status:** The existing Oracle `STAFF` table does not contain an `ACCOUNT_STATUS` column, so staff management strictly uses the existing columns (`STAFF_ID`, `FULL_NAME`, `USERNAME`, `EMAIL`, `STAFF_ROLE`, `DEPARTMENT`, `POSITION`).
- **Cross-database `REPORT_ID` validation:** When MySQL is offline/unreachable, `REPORT_ID` checks gracefully report MySQL unavailable so Module 1 and Module 4 remain usable without crashing. Confirm the current MySQL host/IP with Module 2 owner (Adlina) when running integrated demos.
