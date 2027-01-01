# FraudShieldMY

## Online Scam Reporting, Risk Verification, Case Investigation, Evidence & AI Management Platform

FraudShieldMY is a centralised Malaysian anti-scam platform developed at **Universiti Teknikal Malaysia Melaka (UTeM)** using a distributed **four-database, five-module** architecture unified behind one FastAPI backend.

---

### Architecture & Five Modules

| Module | Scope | Owner | Database |
|---|---|---|---|
| **Module 1** | User Management & Fraud Risk | Sara | **Oracle Database** |
| **Module 2** | Fraud Incident Reporting | Adlina | **MySQL** |
| **Module 3** | Case & Investigation Management | Syu | **Microsoft SQL Server** |
| **Module 4** | Evidence Management | Idham | **Oracle Database** |
| **Module 5** | Fraud Analytics & Alert Management | Airel | **PostgreSQL** |

> **Database isolation:** Each engine remains independent with **no cross-database foreign keys**. Relationships (such as `REPORT_ID` references or cross-DB investigator notifications) are resolved strictly at the application layer with graceful fallbacks when a remote database is unavailable. Teammate module folders (`Module2_Fraud_Reporting/`, `Module3_Case_Investigation/`, `Module5_Fraud_Analytics/`) are preserved untouched via adapter layers (`backend/services/module*_adapter.py`).

---

## Completed Development & Verification Phases

- **Phase 1 — Four-Database Integration:** Oracle, MySQL, PostgreSQL, and SQL Server live adapters and CRUD round-trips verified.
- **Phase 2A–2E — UI/UX Redesign, Auth & Password Reset:** Unified design system, landing page, mobile drawer navigation, role dashboards, Argon2id authentication, secure Oracle `PASSWORD_RESET_TOKEN` forgot/reset workflow, and complete Modules 1–5 UI redesign (`72f4c22`).
- **Stage 6 (6A–6E) — Unified Event-Driven Notification System (`1588158`):**
  - Additive PostgreSQL `public.fraud_notification` Option A migration preserving all 7 legacy records (`[1, 2, 3, 4, 5, 9, 10]`).
  - Core notification service & 3-role REST APIs (`/notifications`, `/api/notifications`, `/api/notifications/unread-count`, `/read`, `/unread`, `/read-all`).
  - Post-commit event hooks across Auth, Modules 1–5, and hourly-deduplicated DB health alerts with deterministic recipient-scoped `event_key` deduplication.
  - Global topbar bell (`99+` badge, 60-second visibility-aware polling, in-flight guard) and full Notification Centre UI using safe `textContent` DOM rendering.
  - Hardened Stage 6E live E2E QA: **21/21 passed**, byte-for-byte baseline preservation.
- **Stage 7 — Module 3 Live SQL Server End-to-End QA:**
  - Verified live SQL Server CRUD, case updates/reassignment, closure, progress lifecycle, FK conflict HTTP `409` handling, invalid ref HTTP `400`/`404`/`422` handling, RBAC, and live cross-DB notifications (**13/13 passed**, byte-for-byte baseline preservation).
- **Phase 3 (3A–3F) — Complete AI Integration:**
  - **Floating AI Chatbot (3A):** Accessible from every authenticated page via bottom-right button (`EN` / `BM` / `中文`, role-aware suggested questions, session history cleared on logout, copy/clear controls, mobile-friendly sheet).
  - **AI Scam Risk Analyser (3B):** `/ai/scam-analyser` & `/api/ai/analyze-scam` — detects impersonation, urgency/threats, OTP/TAC/payment demands, shorteners/APK links, unrealistic rewards, and secrecy cues; scores `0–100` (`Low` / `Medium` / `High` / `Critical`) with safe Malaysian next steps (**Semak Mule** & **NSRC 997**).
  - **AI Entity Verification Assistant (3C):** `/ai/entity-assistant` & `/api/ai/verify-entity` — checks URLs, phone numbers, emails, and organisation names against Oracle `SUSPICIOUS` (`verified_only=True` for `USER`) and clearly separates **DB-Verified Matches** from **AI Structural Observations**. Never invents matches or fraud verdicts.
  - **AI Fraud Intelligence (3D):** `/ai/intelligence` & `/api/ai/intelligence` — strictly `ADMIN` / `INVESTIGATOR` (`403` for `USER`); aggregates real Module 1 (Oracle), Module 2 (MySQL), and Module 5 (PostgreSQL) metrics with honest per-engine `data_sources`.
  - **Security:** Input validation, per-user sliding-window rate limiting (HTTP `429`), prompt-injection refusal guard, zero secret exposure, safe `textContent` DOM rendering.

---

## Technology Stack

- **Backend:** Python 3, FastAPI, Pydantic v2, Starlette Sessions, Argon2id (`argon2-cffi`), `httpx`
- **Frontend:** Jinja2 templates, HTML, CSS, JavaScript, Lucide icons
- **Databases:** Oracle (`oracledb`), MySQL (`PyMySQL`), Microsoft SQL Server (`pyodbc`), PostgreSQL (`psycopg`)
- **AI Provider Layer:** Replaceable Google Gemini REST API (`backend/services/ai_provider.py`) with built-in deterministic local rule-based fallback engine

---

## User Roles & Access Control (RBAC)

| Role | Login / Registration | Permitted Access |
|---|---|---|
| **USER** | `/login`, `/register` | Personal dashboard, profile, password reset, Module 1 (`VERIFIED` suspicious entities + own-session verification requests), Module 2 (submit & view own reports), personal notifications (`/notifications`), AI Chatbot, Scam Analyser, Entity Assistant (`verified_only`). |
| **INVESTIGATOR** | `/investigator/login`, `/investigator/register` *(invite code)* | Staff dashboard, Module 1 full queue, Module 2 report management, Module 3 cases & progress, Module 4 evidence & secure downloads, Module 5 analytics/alerts, private + authorised broadcast notifications, AI Fraud Intelligence. |
| **ADMIN** | `/admin/login`, `/admin/register` *(admin code)* | Full access across all 5 modules, user & staff management, Module 3 investigator CRUD, Module 5 CRUD, legacy + `ADMIN` + `ALL` notifications, AI Fraud Intelligence. |

Passwords are hashed server-side with **Argon2id**. `PASSWORD_HASH`, invite codes, API keys, and uploaded evidence paths are never exposed in responses.

---

## Installation & Configuration

### 1. Create / Activate Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and fill in your credentials (**never commit `.env`**):

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Key variable groups in `.env.example`:
- **Security:** `SESSION_SECRET`, `INVESTIGATOR_REGISTRATION_CODE`, `ADMIN_REGISTRATION_CODE`
- **Databases:** `ORACLE_*`, `MYSQL_*`, `SQLSERVER_*`, `POSTGRES_*`
- **Evidence Storage:** `EVIDENCE_MAX_FILE_SIZE_MB` (default `10`), `EVIDENCE_UPLOAD_DIR` (`uploads/evidence`, private outside `/static`)
- **Password Reset SMTP (optional):** `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `APP_BASE_URL`, `PASSWORD_RESET_EXPIRY_MINUTES`
- **Module Data Modes:** `MODULE2_DATA_MODE`, `MODULE3_DATA_MODE`, `MODULE5_DATA_MODE` (`demo` | `auto` | `live`)
- **AI Provider (optional):**

```env
AI_PROVIDER=gemini
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-2.5-flash
AI_TIMEOUT_SECONDS=15
AI_RATE_LIMIT_PER_MIN=20
```

#### Local Fallback Mode (Honest Provider Behaviour)
- When `GEMINI_API_KEY` is blank (or if Gemini times out / returns an error), FraudShieldMY automatically runs the **built-in deterministic local rule-based engine** and displays an amber **`Local Engine`** badge (`provider_mode: "fallback"`).
- **Note:** Phase 3 automated tests verify live Gemini integration via **mocks** and local fallback end-to-end. Live Gemini API calls will run automatically once a valid `GEMINI_API_KEY` is configured in `.env` and the server is restarted (no extra packages needed — uses `httpx`).

---

## Starting the Server (Port 8002)

```bash
uvicorn main:app --host 127.0.0.1 --port 8002 --reload
```

Key URLs:
- Landing Page: `http://127.0.0.1:8002/`
- Swagger API Documentation: `http://127.0.0.1:8002/docs`
- All Databases Health Check: `http://127.0.0.1:8002/db/health/all`
- Notification Centre: `http://127.0.0.1:8002/notifications`
- AI Studio (all roles; Intelligence tab staff-only): `http://127.0.0.1:8002/ai`
- Auth Portals: `/login`, `/register`, `/forgot-password`, `/investigator/login`, `/investigator/register`, `/admin/login`, `/admin/register`
- Modules:
  - Module 1: `/manage/users`, `/manage/staff`, `/manage/suspicious`, `/manage/verifications`
  - Module 2: `/module2/reports`, `/module2/categories`
  - Module 3: `/module3/cases`, `/module3/cases/new`, `/module3/investigation-progress`
  - Module 4: `/manage/evidence-types`, `/manage/evidence`
  - Module 5: `/module5/analytics`, `/module5/fraud-analysis`, `/module5/notifications`

---

## Running Automated Tests

The test suite mocks database writes and AI provider calls so live records are never altered:

```bash
python3 -m unittest tests.test_app -v
```

Latest verified count: **65/65 tests passing**.

---

## Final Feature Checklist & Demo Sequence

### Feature Checklist
- [x] Four-database distributed architecture (Oracle, MySQL, SQL Server, PostgreSQL)
- [x] Three-role authentication, Argon2id hashing, RBAC, profile & password reset
- [x] Module 1 (Users, Staff, Suspicious Entities, Verification Requests)
- [x] Module 2 (Fraud Reports, Categories, Status Management)
- [x] Module 3 (Fraud Cases, Investigator Assignment, Progress Tracking, FK `409` handling)
- [x] Module 4 (Evidence Types, Secure UUID Uploads, Role-Protected Downloads)
- [x] Module 5 (Analytics, Fraud Analysis, Alert Records & Legacy Compatibility)
- [x] Stage 6 Unified Notification System (Bell, `99+`, 60s Polling, Centre, Event Hooks)
- [x] Phase 3 AI Suite (Floating Chatbot, Scam Risk Analyser, Entity Assistant, Fraud Intelligence, EN/BM/ZH, Rate Limit, Injection Guard, Local Fallback)

### Recommended Demo Sequence
1. **USER Demo (`/login`):**
   - View personal dashboard & live notification bell (`99+` / unread badge).
   - Submit a test fraud report in Module 2 → verify notification appears in `/notifications`.
   - Open the floating **AI Assistant** → switch `EN` / `BM` / `中文` → paste a suspicious PDRM/OTP SMS → test Copy & Clear.
   - Open **AI Studio (`/ai`)** → run **Scam Risk Analyser** and **Entity Verification Assistant** (confirm clear distinction between DB matches and AI assessment).
2. **INVESTIGATOR Demo (`/investigator/login`):**
   - View assigned verification queue, Module 3 cases & progress, Module 4 evidence upload/download.
   - Open Notification Centre → verify private vs broadcast alerts.
   - Open **AI Studio → Fraud Intelligence** → generate cross-database intelligence summary; ask chatbot for an investigation note template.
3. **ADMIN Demo (`/admin/login`):**
   - Open `/admin/dashboard` → confirm live 4-database health badges (or `/db/health/all`).
   - Show User/Staff management, Module 5 analytics/legacy alerts, and Notification Centre (including `Legacy Record` badges).
   - Show `/docs` OpenAPI documentation and `/ai/intelligence` executive summary.

---

## Known Limitations

- **Live Gemini API:** Not invoked during automated QA because no `GEMINI_API_KEY` is currently set in `.env`; local fallback engine is active and clearly labelled.
- **SQL Server `FRAUD_CASE`:** No `priority` column in the current schema, so case-priority-change notifications are not supported yet.
- **Oracle `VERIFICATION_REQUEST`:** No `USER_ID` column; public users view session-tracked requests while staff manage the full queue.
- **Oracle `STAFF`:** No `ACCOUNT_STATUS` column; staff management preserves the existing schema strictly.
- **SMTP:** Forgot-password tokens work securely; outbound email delivery activates once `SMTP_*` variables are configured in `.env`.
