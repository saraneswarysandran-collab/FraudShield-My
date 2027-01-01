"""
Automated test suite for FraudShieldMY Module 1 & Module 4.
Uses Python's standard unittest (also discoverable by pytest) with mocked
database services so live Oracle records are NEVER modified.

Run with:
    python tests/test_app.py
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

os.environ.setdefault("SESSION_SECRET", "test-session-secret-key-for-automated-tests-123456")
os.environ.setdefault("INVESTIGATOR_REGISTRATION_CODE", "INV-TEST-CODE")
os.environ.setdefault("ADMIN_REGISTRATION_CODE", "ADM-TEST-CODE")
os.environ["MODULE2_DATA_MODE"] = "demo"
os.environ["MODULE3_DATA_MODE"] = "demo"
os.environ["MODULE5_DATA_MODE"] = "demo"

from backend.auth.security import hash_password, verify_password
from backend.core.db_utils import map_oracle_error, serialize_row
from backend.services.file_storage import resolve_safe_file_path
from main import app


def _login_as(client: TestClient, role: str, user_id: int = 10, username: str = "tester"):
    login_url = {
        "USER": "/login",
        "INVESTIGATOR": "/investigator/login",
        "ADMIN": "/admin/login",
    }[role]
    account = {
        "id": user_id,
        "username": username,
        "full_name": f"Test {role.title()}",
        "email": f"{username}@example.my",
        "role": role,
    }
    with patch("backend.routers.auth.authenticate_account", return_value=(account, None, 200)):
        resp = client.post(
            login_url,
            data={"username": username, "password": "Password123"},
            follow_redirects=False,
        )
    assert resp.status_code == 303, f"Login failed: {resp.status_code}"
    return resp


class TestFraudShieldMY(unittest.TestCase):

    def setUp(self):
        self.client = TestClient(app)

    # ---- Public Pages & Auth Portals ----

    def test_public_pages_render(self):
        for path in [
            "/",
            "/login",
            "/register",
            "/investigator/login",
            "/investigator/register",
            "/admin/login",
            "/admin/register",
        ]:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Failed for {path}")

    def test_staff_register_redirects_to_investigator(self):
        resp = self.client.get("/staff/register", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["location"], "/investigator/register")

    def test_protected_pages_redirect_unauthenticated(self):
        for path in [
            "/user/dashboard",
            "/investigator/dashboard",
            "/admin/dashboard",
            "/profile",
            "/manage/users",
            "/manage/staff",
            "/manage/suspicious",
            "/manage/verifications",
            "/manage/evidence-types",
            "/manage/evidence",
        ]:
            resp = self.client.get(path, follow_redirects=False)
            self.assertEqual(resp.status_code, 303, f"Expected redirect for {path}")
            self.assertIn("/login", resp.headers["location"])

    def test_login_invalid_credentials(self):
        with patch(
            "backend.routers.auth.authenticate_account",
            return_value=(None, "Invalid username/email or password.", 401),
        ):
            resp = self.client.post("/login", data={"username": "bad", "password": "wrong"})
        self.assertEqual(resp.status_code, 401)
        self.assertIn("Invalid username/email or password.", resp.text)

    def test_login_inactive_user_blocked(self):
        with patch(
            "backend.routers.auth.authenticate_account",
            return_value=(None, "Your account is currently inactive. Please contact the administrator.", 403),
        ):
            resp = self.client.post("/login", data={"username": "inactive_user", "password": "Password123"})
        self.assertEqual(resp.status_code, 403)
        self.assertIn("inactive", resp.text.lower())

    def test_public_registration_validation_errors(self):
        resp = self.client.post("/register", data={
            "full_name": "A",
            "username": "ab",
            "email": "not-an-email",
            "password": "short",
            "confirm_password": "different",
        })
        self.assertEqual(resp.status_code, 400)

    def test_public_registration_success_redirects(self):
        with patch("backend.routers.auth.register_public_user", return_value={"user_id": 99, "role": "USER"}) as mock_reg:
            resp = self.client.post(
                "/register",
                data={
                    "full_name": "Nur Aina Demo",
                    "username": "aina_demo",
                    "email": "aina@example.my",
                    "phone_number": "+60123456789",
                    "password": "Password123",
                    "confirm_password": "Password123",
                },
                follow_redirects=False,
            )
        self.assertEqual(resp.status_code, 303)
        self.assertEqual(resp.headers["location"], "/login?registered=1")
        mock_reg.assert_called_once()

    def test_restricted_admin_registration_rejects_wrong_code(self):
        resp = self.client.post("/admin/register", data={
            "full_name": "Evil User",
            "username": "evil_admin",
            "email": "evil@example.my",
            "department": "IT",
            "position": "None",
            "registration_code": "WRONG-CODE",
            "password": "Password123",
            "confirm_password": "Password123",
        })
        self.assertEqual(resp.status_code, 403)

    def test_restricted_investigator_registration_rejects_wrong_code(self):
        resp = self.client.post("/investigator/register", data={
            "full_name": "Fake Inv",
            "username": "fake_inv",
            "email": "fake@example.my",
            "department": "Unit",
            "position": "Officer",
            "registration_code": "WRONG-CODE",
            "password": "Password123",
            "confirm_password": "Password123",
        })
        self.assertEqual(resp.status_code, 403)

    def test_logout_clears_session(self):
        for role in ("USER", "INVESTIGATOR", "ADMIN"):
            _login_as(self.client, role, 7, f"user_{role.lower()}")
            resp = self.client.post("/logout", follow_redirects=False)
            self.assertEqual(resp.status_code, 303)
            self.assertEqual(resp.headers["location"], "/")
            self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
            home = self.client.get("/")
            self.assertEqual(home.status_code, 200)
            self.assertIn("FraudShield", home.text)

    # ---- Auth & RBAC on API ----

    def test_api_requires_authentication(self):
        for method, path in [
            ("GET", "/users"),
            ("GET", "/staff"),
            ("GET", "/suspicious"),
            ("GET", "/verification-requests"),
            ("GET", "/verification-requests/mine"),
            ("GET", "/evidence-types"),
            ("GET", "/evidence"),
            ("GET", "/api/auth/me"),
            ("GET", "/api/dashboard/stats"),
            ("GET", "/tables"),
        ]:
            resp = self.client.request(method, path)
            self.assertEqual(resp.status_code, 401, f"Expected 401 for {method} {path}")

    def test_user_role_rbac_restrictions(self):
        _login_as(self.client, "USER", 7, "aina")

        # Blocked from admin & staff pages
        for path in [
            "/admin/dashboard",
            "/investigator/dashboard",
            "/manage/users",
            "/manage/staff",
            "/manage/evidence",
            "/manage/evidence-types",
        ]:
            self.assertEqual(self.client.get(path).status_code, 403, f"Expected 403 for {path}")

        # Allowed on own dashboard & profile
        self.assertEqual(self.client.get("/user/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/profile").status_code, 200)

        # Blocked from admin/investigator APIs
        self.assertEqual(self.client.get("/users").status_code, 403)
        self.assertEqual(self.client.get("/users/999").status_code, 403)
        self.assertEqual(self.client.get("/staff").status_code, 403)
        self.assertEqual(self.client.get("/verification-requests").status_code, 403)
        self.assertEqual(self.client.get("/evidence-types").status_code, 403)
        self.assertEqual(self.client.get("/evidence").status_code, 403)
        self.assertEqual(self.client.get("/api/dashboard/stats").status_code, 403)
        self.assertEqual(
            self.client.post("/suspicious", json={
                "suspicious_type": "PHONE_NUMBER",
                "suspicious_value": "+60190001122",
                "report_id": 10,
            }).status_code,
            403,
        )

        # User suspicious lookup is forced to verified_only=True
        with patch("backend.routers.suspicious.list_suspicious", return_value={"table": "SUSPICIOUS", "total_records": 0, "records": []}) as mock_list:
            resp = self.client.get("/suspicious")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(mock_list.call_args.kwargs["verified_only"])

        # User cannot escalate own account_status
        with patch("backend.routers.users.update_user_record", return_value={"message": "ok", "record": {"user_id": 7}}) as mock_upd:
            resp = self.client.put("/users/7", json={"full_name": "Aina Updated", "account_status": "SUSPENDED"})
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("account_status", mock_upd.call_args.args[1])

    def test_investigator_role_rbac_restrictions(self):
        _login_as(self.client, "INVESTIGATOR", 3, "inv_imran")

        self.assertEqual(self.client.get("/investigator/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/manage/evidence").status_code, 200)
        self.assertEqual(self.client.get("/manage/evidence-types").status_code, 200)
        self.assertEqual(self.client.get("/manage/suspicious").status_code, 200)
        self.assertEqual(self.client.get("/manage/verifications").status_code, 200)

        # Blocked from admin-only pages/actions
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/manage/users").status_code, 403)
        self.assertEqual(self.client.get("/manage/staff").status_code, 403)
        self.assertEqual(self.client.get("/users").status_code, 403)
        self.assertEqual(self.client.delete("/evidence-types/1").status_code, 403)
        self.assertEqual(self.client.delete("/verification-requests/1").status_code, 403)
        self.assertEqual(self.client.get("/staff/999").status_code, 403)

    # ---- Password Security & No Leakage ----

    def test_serialize_row_strips_password_hash(self):
        row = serialize_row(
            ["USER_ID", "USERNAME", "PASSWORD_HASH", "EMAIL"],
            (1, "demo", "$argon2id$secret", "demo@example.my"),
        )
        self.assertNotIn("password_hash", row)
        self.assertEqual(row["username"], "demo")

    def test_argon2_hash_and_verify(self):
        h = hash_password("MySecurePass1")
        self.assertTrue(h.startswith("$argon2"))
        self.assertNotIn("MySecurePass1", h)
        self.assertTrue(verify_password("MySecurePass1", h))
        self.assertFalse(verify_password("WrongPass1", h))

    # ---- Module 1 CRUD & Validation ----

    def test_admin_user_crud_and_validation(self):
        _login_as(self.client, "ADMIN", 1, "admin_demo")

        bad = self.client.post("/users", json={
            "full_name": "Bad Pw User",
            "username": "badpw",
            "email": "bad@example.my",
            "password": "weak",
        })
        self.assertEqual(bad.status_code, 422)

        bad_status = self.client.patch("/users/5/status", json={"account_status": "HACKED"})
        self.assertEqual(bad_status.status_code, 422)

        with patch("backend.routers.users.list_users", return_value={"table": "USER_ACCOUNT", "total_records": 1, "records": [{"user_id": 5, "username": "demo", "email": "d@example.my", "account_status": "ACTIVE"}]}):
            r = self.client.get("/users")
            self.assertEqual(r.status_code, 200)
            self.assertNotIn("password_hash", r.text)

        with patch("backend.routers.users.create_user_admin", return_value={"message": "created", "record": {"user_id": 12}}):
            r = self.client.post("/users", json={
                "full_name": "New Demo User",
                "username": "new_demo",
                "email": "newdemo@example.my",
                "password": "Password123",
                "account_status": "ACTIVE",
            })
            self.assertEqual(r.status_code, 201)

        with patch("backend.routers.users.update_user_status", return_value={"message": "updated", "record": {"user_id": 12, "account_status": "SUSPENDED"}}):
            r = self.client.patch("/users/12/status", json={"account_status": "SUSPENDED"})
            self.assertEqual(r.status_code, 200)

        with patch("backend.routers.users.delete_user_record", return_value={"message": "deleted", "user_id": 12}):
            r = self.client.delete("/users/12")
            self.assertEqual(r.status_code, 200)

    def test_admin_staff_crud_and_role_validation(self):
        _login_as(self.client, "ADMIN", 1, "admin_demo")

        bad_role = self.client.post("/staff", json={
            "full_name": "Bad Role",
            "username": "badrole",
            "email": "bad@example.my",
            "password": "Password123",
            "staff_role": "SUPERUSER",
        })
        self.assertEqual(bad_role.status_code, 422)

        with patch("backend.routers.staff.create_staff_admin", return_value={"message": "created", "record": {"staff_id": 2}}):
            r = self.client.post("/staff", json={
                "full_name": "Imran Zulkifli",
                "username": "inv_imran",
                "email": "imran@example.my",
                "password": "Password123",
                "staff_role": "INVESTIGATOR",
                "department": "Cyber Fraud",
                "position": "Officer",
            })
            self.assertEqual(r.status_code, 201)

        with patch("backend.routers.staff.update_staff_record", return_value={"message": "updated", "record": {"staff_id": 2}}):
            self.assertEqual(self.client.put("/staff/2", json={"department": "Digital Forensics"}).status_code, 200)

        with patch("backend.routers.staff.delete_staff_record", return_value={"message": "deleted", "staff_id": 2}):
            self.assertEqual(self.client.delete("/staff/2").status_code, 200)

    def test_suspicious_and_verification_crud(self):
        _login_as(self.client, "ADMIN", 1, "admin_demo")

        self.assertEqual(self.client.post("/suspicious", json={
            "report_id": 101,
            "suspicious_type": "MAGIC_WAND",
            "suspicious_value": "abc123",
        }).status_code, 422)

        self.assertEqual(self.client.post("/verification-requests", json={"report_id": 0}).status_code, 422)

        with patch("backend.routers.verification.create_verification_request_record", return_value={"message": "created", "record": {"request_id": 50}}):
            self.assertEqual(self.client.post("/verification-requests", json={"report_id": 101, "verification_notes": "Check this number"}).status_code, 201)

        with patch("backend.routers.verification.update_verification_request_record", return_value={"message": "updated", "record": {"request_id": 50}}):
            self.assertEqual(self.client.put("/verification-requests/50", json={"request_status": "VERIFIED"}).status_code, 200)

        with patch("backend.routers.verification.delete_verification_request_record", return_value={"message": "deleted", "request_id": 50}):
            self.assertEqual(self.client.delete("/verification-requests/50").status_code, 200)

        with patch("backend.routers.suspicious.create_suspicious_record", return_value={"message": "created", "record": {"suspicious_id": 7}}):
            self.assertEqual(self.client.post("/suspicious", json={
                "report_id": 101,
                "suspicious_type": "PHONE_NUMBER",
                "suspicious_value": "+60190001122",
                "risk_level": "HIGH",
            }).status_code, 201)

        with patch("backend.routers.suspicious.update_suspicious_record", return_value={"message": "updated", "record": {"suspicious_id": 7}}):
            self.assertEqual(self.client.put("/suspicious/7", json={"verification_status": "VERIFIED"}).status_code, 200)

        with patch("backend.routers.suspicious.delete_suspicious_record", return_value={"message": "deleted", "suspicious_id": 7}):
            self.assertEqual(self.client.delete("/suspicious/7").status_code, 200)

    # ---- Module 4 CRUD & Secure File Uploads ----

    def test_evidence_crud_and_upload_security(self):
        _login_as(self.client, "INVESTIGATOR", 3, "inv_imran")

        with patch("backend.routers.evidence.create_evidence_type_record", return_value={"message": "created", "record": {"evidence_type_id": 3}}):
            self.assertEqual(self.client.post("/evidence-types", json={"type_name": "SMS Scam Message", "description": "SMS captures"}).status_code, 201)

        with patch("backend.routers.evidence.update_evidence_type_record", return_value={"message": "updated", "record": {"evidence_type_id": 3}}):
            self.assertEqual(self.client.put("/evidence-types/3", json={"description": "Updated desc"}).status_code, 200)

        # Invalid extension rejected
        r = self.client.post(
            "/api/evidence/upload",
            data={"evidence_type_id": "2", "report_id": "101", "evidence_name": "Evil Script"},
            files={"file": ("malware.exe", b"MZfakeexe", "application/octet-stream")},
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("Unsupported file type", r.json()["detail"])

        # Fake PDF magic bytes rejected
        r = self.client.post(
            "/api/evidence/upload",
            data={"evidence_type_id": "2", "report_id": "101", "evidence_name": "Fake PDF"},
            files={"file": ("fake.pdf", b"not really a pdf", "application/pdf")},
        )
        self.assertEqual(r.status_code, 400)

        # Empty file rejected
        r = self.client.post(
            "/api/evidence/upload",
            data={"evidence_type_id": "2", "report_id": "101", "evidence_name": "Empty PDF"},
            files={"file": ("empty.pdf", b"", "application/pdf")},
        )
        self.assertEqual(r.status_code, 400)

        # Valid PDF upload + authenticated download
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("backend.services.file_storage.get_upload_dir", return_value=Path(tmpdir)), \
                 patch("backend.routers.evidence.create_evidence_record") as mock_create:
                mock_create.return_value = {"message": "created", "record": {"evidence_id": 44, "has_file": True}}
                r = self.client.post(
                    "/api/evidence/upload",
                    data={
                        "evidence_type_id": "2",
                        "report_id": "101",
                        "evidence_name": "DuitNow Receipt",
                        "evidence_date": "2026-12-20",
                    },
                    files={"file": ("receipt.pdf", b"%PDF-1.4\nDemo content\n", "application/pdf")},
                )
                self.assertEqual(r.status_code, 201)
                saved_key = mock_create.call_args.kwargs["stored_file_key"]
                self.assertTrue(saved_key.startswith("ev_") and saved_key.endswith(".pdf"))
                self.assertTrue((Path(tmpdir) / saved_key).is_file())

                with patch("backend.routers.evidence.get_evidence_by_id", return_value={"evidence_id": 44, "evidence_file_path": saved_key}):
                    dl = self.client.get("/api/evidence/44/download")
                    self.assertEqual(dl.status_code, 200)
                    self.assertEqual(dl.headers["x-content-type-options"], "nosniff")
                    self.assertTrue(dl.content.startswith(b"%PDF-1.4"))

        with patch("backend.routers.evidence.update_evidence_record", return_value={"message": "updated", "record": {"evidence_id": 44}}):
            self.assertEqual(self.client.put("/evidence/44", json={"evidence_name": "Updated Receipt"}).status_code, 200)

        with patch("backend.routers.evidence.delete_evidence_record", return_value={"message": "deleted", "evidence_id": 44}):
            self.assertEqual(self.client.delete("/evidence/44").status_code, 200)

    def test_path_traversal_blocked(self):
        with self.assertRaises(HTTPException) as ctx:
            resolve_safe_file_path("../../etc/passwd")
        self.assertIn(ctx.exception.status_code, (400, 404))

    def test_oracle_error_mapping(self):
        self.assertEqual(map_oracle_error(Exception("ORA-00001: unique constraint (SARA.UQ_USER_EMAIL) violated")).status_code, 409)
        self.assertEqual(map_oracle_error(Exception("ORA-02291: integrity constraint (SARA.FK_EVIDENCE_TYPE) violated")).status_code, 400)
        self.assertEqual(map_oracle_error(Exception("ORA-02292: integrity constraint violated - child record found")).status_code, 409)
        self.assertEqual(map_oracle_error(Exception("ORA-02290: check constraint violated")).status_code, 400)
        self.assertEqual(map_oracle_error(Exception("ORA-12899: value too large for column")).status_code, 400)
        self.assertEqual(map_oracle_error(Exception("ORA-12170: TNS:Connect timeout occurred")).status_code, 503)

    def test_mysql_offline_fallback_works(self):
        with patch("backend.services.mysql_report_check.get_mysql_connection", side_effect=OSError("timed out")):
            _login_as(self.client, "USER", 7, "aina")
            r = self.client.get("/api/reports/check/101")
            self.assertEqual(r.status_code, 200)
            body = r.json()
            self.assertFalse(body["available"])
            self.assertIsNone(body["valid"])

    def test_all_databases_health_handles_failures(self):
        with patch("main.get_oracle_connection", side_effect=RuntimeError("offline")), \
             patch("main.get_mysql_connection", side_effect=OSError("timeout")), \
             patch("main.get_postgresql_connection", side_effect=OSError("refused")), \
             patch("main.get_sqlserver_connection", side_effect=OSError("unreachable")):
            r = self.client.get("/db/health/all")
            self.assertEqual(r.status_code, 200)
            data = r.json()
            self.assertEqual(data["connected_databases"], 0)
            self.assertEqual(data["overall_status"], "Partial Connection")
            self.assertNotIn("password", r.text.lower())

    def test_security_headers_present(self):
        resp = self.client.get("/")
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")

    # ---- Module 3 & Module 5 Integration ----

    def test_module3_and_module5_require_auth(self):
        for path in [
            "/module3/cases",
            "/module3/cases/new",
            "/module3/cases/FC001",
            "/module3/investigation-progress",
            "/module5/analytics",
            "/module5/fraud-analysis",
            "/module5/notifications",
        ]:
            resp = self.client.get(path, follow_redirects=False)
            self.assertEqual(resp.status_code, 303, f"Expected redirect for {path}")
            self.assertIn("/login", resp.headers["location"])

        for path in [
            "/module3/api/cases",
            "/module3/api/investigators",
            "/module3/api/investigation-progress",
            "/module5/api/analytics",
            "/module5/api/fraud-analysis",
            "/module5/api/notifications",
        ]:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 401, f"Expected 401 for {path}")

    def test_module3_and_module5_block_user_role(self):
        _login_as(self.client, "USER", 7, "aina")

        for path in [
            "/module3/cases",
            "/module3/cases/new",
            "/module3/cases/FC001",
            "/module3/investigation-progress",
            "/module5/analytics",
            "/module5/fraud-analysis",
            "/module5/notifications",
            "/module3/api/cases",
            "/module5/api/analytics",
            "/module5/api/notifications",
        ]:
            self.assertEqual(self.client.get(path).status_code, 403, f"Expected 403 for {path}")

    def test_module3_and_module5_accessible_in_demo_mode_for_investigator_and_admin(self):
        for role in ("INVESTIGATOR", "ADMIN"):
            _login_as(self.client, role, 1 if role == "ADMIN" else 3, f"test_{role.lower()}")

            # Central dashboards show all 5 modules
            dash_path = "/admin/dashboard" if role == "ADMIN" else "/investigator/dashboard"
            dash = self.client.get(dash_path)
            self.assertEqual(dash.status_code, 200)
            self.assertIn("/module2/reports", dash.text)
            self.assertIn("/module3/cases", dash.text)
            self.assertIn("/module5/analytics", dash.text)
            self.assertNotIn("Pending Integration", dash.text)
            self.assertIn("Demo", dash.text)
            self.assertIn("Main Page", dash.text)

            # Module 3 pages render with clear DEMO MODE banner
            for path in [
                "/module3/cases",
                "/module3/cases/new",
                "/module3/cases/FC001",
                "/module3/investigation-progress",
            ]:
                resp = self.client.get(path)
                self.assertEqual(resp.status_code, 200, f"{role} failed on {path}")
                self.assertIn("DEMO MODE", resp.text)

            # Module 3 missing case returns 404 cleanly
            self.assertEqual(self.client.get("/module3/cases/NOPE999").status_code, 404)

            # Module 5 pages render with clear DEMO MODE banner
            for path in [
                "/module5/analytics",
                "/module5/fraud-analysis",
                "/module5/notifications",
            ]:
                resp = self.client.get(path)
                self.assertEqual(resp.status_code, 200, f"{role} failed on {path}")
                self.assertIn("DEMO MODE", resp.text)

            # Module 3 & 5 APIs return data_source="demo"
            m3_api = self.client.get("/module3/api/cases")
            self.assertEqual(m3_api.status_code, 200)
            self.assertEqual(m3_api.json()["data_source"], "demo")

            m5_api = self.client.get("/module5/api/analytics")
            self.assertEqual(m5_api.status_code, 200)
            self.assertEqual(m5_api.json()["data_source"], "demo")
            self.assertTrue(len(m5_api.json()["trend_labels"]) > 0)
            self.assertTrue(len(m5_api.json()["trend_values"]) > 0)

    def test_module3_and_module5_static_assets_isolated(self):
        self.assertEqual(self.client.get("/static/css/dashboard.css").status_code, 200)
        self.assertEqual(self.client.get("/static/css/modules_compat.css").status_code, 200)
        self.assertEqual(self.client.get("/static/module3/js/module.js").status_code, 200)
        self.assertEqual(self.client.get("/static/module5/js/module.js").status_code, 200)
        self.assertEqual(self.client.get("/static/module3/css/module.css").status_code, 200)
        self.assertEqual(self.client.get("/static/module5/css/module.css").status_code, 200)

    def test_module3_demo_create_case_and_module5_mark_read(self):
        _login_as(self.client, "INVESTIGATOR", 3, "inv_demo")

        from backend.services import module3_adapter, module5_adapter
        orig_cases = list(module3_adapter._demo_cases_state)
        orig_alerts = [dict(a) for a in module5_adapter._demo_alerts_state]
        try:
            bad = self.client.post("/module3/api/cases", json={
                "ReportID": "FR099",
                "InvestigatorID": "INV001",
                "caseTitle": "Invalid String IDs",
                "caseStatus": "Open",
            })
            self.assertEqual(bad.status_code, 422)

            r = self.client.post("/module3/api/cases", json={
                "ReportID": 99,
                "InvestigatorID": 1,
                "caseTitle": "Demo Test Case",
                "caseStatus": "Open",
            })
            self.assertEqual(r.status_code, 201)
            self.assertEqual(r.json()["data_source"], "demo")
            self.assertIn("Demo Test Case", self.client.get("/module3/cases").text)

            rd = self.client.post("/module5/api/notifications/1/read")
            self.assertEqual(rd.status_code, 200)
            self.assertTrue(rd.json()["updated"])
            self.assertEqual(rd.json()["data_source"], "demo")

            st = self.client.patch("/module3/api/cases/FC001/status", json={"caseStatus": "Closed"})
            self.assertEqual(st.status_code, 200)
            self.assertEqual(st.json()["status"], "Closed")
            self.assertEqual(st.json()["data_source"], "demo")

            bad_st = self.client.patch("/module3/api/cases/FC001/status", json={"caseStatus": "Hacked"})
            self.assertEqual(bad_st.status_code, 400)
        finally:
            module3_adapter._demo_cases_state[:] = orig_cases
            module5_adapter._demo_alerts_state[:] = orig_alerts

    def test_open_redirect_blocked_and_post_routes_protected(self):
        # Backslash & protocol-relative next URLs fall back to role dashboard
        account = {"id": 9, "username": "u9", "full_name": "U9", "email": "u9@example.my", "role": "USER"}
        with patch("backend.routers.auth.authenticate_account", return_value=(account, None, 200)):
            r1 = self.client.post("/login", data={"username": "u9", "password": "Password123", "next": "//evil.com"}, follow_redirects=False)
            self.assertEqual(r1.headers["location"], "/user/dashboard")
            self.client.post("/logout")
            r2 = self.client.post("/login", data={"username": "u9", "password": "Password123", "next": "/\\evil.com"}, follow_redirects=False)
            self.assertEqual(r2.headers["location"], "/user/dashboard")

        # Unauthenticated POST to Module 3 / 5 actions blocked
        self.client.post("/logout")
        self.assertEqual(self.client.post("/module3/api/cases", json={"caseTitle": "X", "ReportID": "1"}).status_code, 401)
        self.assertEqual(self.client.post("/module5/notifications/1/read").status_code, 401)
        self.assertEqual(self.client.patch("/module3/api/cases/FC001/status", json={"caseStatus": "Closed"}).status_code, 401)

        # USER role blocked on POST / PATCH actions
        _login_as(self.client, "USER", 7, "u7")
        self.assertEqual(self.client.post("/module3/api/cases", json={"caseTitle": "X", "ReportID": "1"}).status_code, 403)
        self.assertEqual(self.client.post("/module5/notifications/1/read").status_code, 403)
        self.assertEqual(self.client.patch("/module3/api/cases/FC001/status", json={"caseStatus": "Closed"}).status_code, 403)

    def test_evidence_upload_clean_validation_message(self):
        _login_as(self.client, "INVESTIGATOR", 3, "inv3")
        r = self.client.post(
            "/api/evidence/upload",
            data={"evidence_type_id": "2", "report_id": "0", "evidence_name": "X"},
        )
        self.assertEqual(r.status_code, 400)
        self.assertNotIn("pydantic.dev", r.json()["detail"])


class TestPhase2CPasswordReset(unittest.TestCase):

    def setUp(self):
        from backend.services.password_reset_service import reset_rate_limiter_state
        reset_rate_limiter_state()
        self.client = TestClient(app)

    def tearDown(self):
        from backend.services.password_reset_service import reset_rate_limiter_state
        reset_rate_limiter_state()

    def test_auth_pages_include_forgot_link_and_toggles(self):
        login = self.client.get("/login")
        self.assertEqual(login.status_code, 200)
        self.assertIn("/forgot-password", login.text)
        self.assertIn("data-toggle-password", login.text)

        reg = self.client.get("/register")
        self.assertEqual(reg.status_code, 200)
        self.assertIn("data-password-strength", reg.text)
        self.assertIn("data-toggle-password", reg.text)

        forgot = self.client.get("/forgot-password")
        self.assertEqual(forgot.status_code, 200)

        _login_as(self.client, "USER", 77, "profile_u")
        prof = self.client.get("/profile")
        self.assertEqual(prof.status_code, 200)
        self.assertIn("data-password-strength", prof.text)
        self.assertIn("/forgot-password", prof.text)

    def test_forgot_password_neutral_response_and_unconfigured_smtp(self):
        from backend.services.password_reset_service import NEUTRAL_RESET_MESSAGE
        with patch("backend.services.password_reset_service.is_smtp_configured", return_value=False):
            r1 = self.client.post("/forgot-password", data={"email": "unknown@example.my"})
            r2 = self.client.post("/forgot-password", data={"email": "known@example.my"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertIn(NEUTRAL_RESET_MESSAGE, r1.text)
        self.assertIn(NEUTRAL_RESET_MESSAGE, r2.text)

    def test_forgot_password_rate_limiting(self):
        with patch("backend.services.password_reset_service.is_smtp_configured", return_value=False):
            statuses = [
                self.client.post("/forgot-password", data={"email": "ratelimit@example.my"}).status_code
                for _ in range(4)
            ]
        self.assertEqual(statuses[:3], [200, 200, 200])
        self.assertEqual(statuses[3], 429)

    def test_reset_token_states_rejected(self):
        from datetime import datetime, timedelta, timezone
        from backend.services.password_reset_service import _evaluate_token_row

        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
        # Missing / invalid
        ok, msg = _evaluate_token_row(None)
        self.assertFalse(ok)
        self.assertIn("invalid", msg.lower())

        # Expired
        ok, msg = _evaluate_token_row((1, "USER", 5, None, now_utc - timedelta(minutes=1), None, None))
        self.assertFalse(ok)
        self.assertIn("expired", msg.lower())

        # Revoked
        ok, msg = _evaluate_token_row((1, "USER", 5, None, now_utc + timedelta(minutes=10), None, now_utc))
        self.assertFalse(ok)
        self.assertIn("newer request", msg.lower())

        # Previously used
        ok, msg = _evaluate_token_row((1, "USER", 5, None, now_utc + timedelta(minutes=10), now_utc, None))
        self.assertFalse(ok)
        self.assertIn("already been used", msg.lower())

        # Valid
        ok, msg = _evaluate_token_row((1, "USER", 5, None, now_utc + timedelta(minutes=10), None, None))
        self.assertTrue(ok)
        self.assertIsNone(msg)

    def test_reset_password_validation_weak_and_mismatch(self):
        raw_tok = "a" * 32
        with patch("backend.routers.auth.validate_reset_token", return_value=(True, None)):
            # Weak password (no number)
            r_weak = self.client.post(
                "/reset-password",
                data={"token": raw_tok, "password": "OnlyLettersPassword", "confirm_password": "OnlyLettersPassword"},
            )
            self.assertEqual(r_weak.status_code, 400)
            self.assertIn("letter and one number", r_weak.text.lower())

            # Mismatch
            r_mismatch = self.client.post(
                "/reset-password",
                data={"token": raw_tok, "password": "StrongPass123", "confirm_password": "DifferentPass123"},
            )
            self.assertEqual(r_mismatch.status_code, 400)
            self.assertIn("do not match", r_mismatch.text.lower())

    def test_reset_password_route_rejects_invalid_and_redirects_on_valid(self):
        r_bad = self.client.get("/reset-password?token=short")
        self.assertEqual(r_bad.status_code, 400)
        self.assertIn("invalid", r_bad.text.lower())

        raw_tok = "x" * 40
        with patch("backend.routers.auth.consume_reset_token_and_update_password", return_value=(True, "Reset OK.")):
            r_ok = self.client.post(
                "/reset-password",
                data={"token": raw_tok, "password": "NewStrongPass99", "confirm_password": "NewStrongPass99"},
                follow_redirects=False,
            )
        self.assertEqual(r_ok.status_code, 303)
        self.assertEqual(r_ok.headers["location"], "/login?reset=1")

    def test_request_reset_preserves_session_but_completed_reset_invalidates(self):
        from datetime import datetime, timedelta, timezone
        from backend.services.password_reset_service import _record_session_invalidation

        # User logs in
        _login_as(self.client, "USER", 42, "sess_user")
        self.assertEqual(self.client.get("/user/dashboard").status_code, 200)

        # Requesting a password reset must NOT invalidate the active session
        with patch("backend.services.password_reset_service.is_smtp_configured", return_value=False):
            r = self.client.post("/forgot-password", data={"email": "sess_user@example.my"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.get("/user/dashboard").status_code, 200)

        # Completing a password reset MUST invalidate sessions created before reset timestamp
        future_epoch = (datetime.now(timezone.utc) + timedelta(seconds=5)).timestamp()
        _record_session_invalidation("USER", 42, future_epoch)
        after = self.client.get("/user/dashboard", follow_redirects=False)
        self.assertEqual(after.status_code, 303)
        self.assertIn("/login", after.headers["location"])

    def test_hash_token_never_stores_plaintext(self):
        from backend.services.password_reset_service import generate_raw_token, hash_token
        raw = generate_raw_token()
        digest = hash_token(raw)
        self.assertNotEqual(raw, digest)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, hash_token(raw))


class TestPhase2EModules235(unittest.TestCase):

    def setUp(self):
        self.client = TestClient(app)

    def test_module2_pages_and_rbac(self):
        _login_as(self.client, "USER", 77, "m2_user")
        r = self.client.get("/module2/reports")
        self.assertEqual(r.status_code, 200)
        self.assertIn("m2Pagination", r.text)
        self.assertIn("Privacy Note", r.text)
        self.assertEqual(self.client.get("/module2/categories").status_code, 403)

        _login_as(self.client, "ADMIN", 1, "m2_admin")
        rc = self.client.get("/module2/categories")
        self.assertEqual(rc.status_code, 200)
        self.assertIn("catPagination", rc.text)

    def test_module3_new_case_uses_integer_report_id(self):
        _login_as(self.client, "INVESTIGATOR", 3, "m3_inv")
        r = self.client.get("/module3/cases/new")
        self.assertEqual(r.status_code, 200)
        self.assertIn('type="number" id="m3ReportId"', r.text)
        self.assertIn('id="m3ReportSelect"', r.text)
        self.assertIn("parseInt(rptEl.value, 10)", r.text)
        self.assertIn("parseInt(invEl.value, 10)", r.text)

        # String ReportID still properly rejected with 422 by backend Pydantic
        bad = self.client.post(
            "/module3/api/cases",
            json={"ReportID": "FR004", "InvestigatorID": 1, "caseTitle": "Bad Case"},
        )
        self.assertEqual(bad.status_code, 422)

    def test_module3_and_module5_unavailable_banners(self):
        _login_as(self.client, "ADMIN", 1, "m35_admin")
        with patch("backend.routers.module3.get_cases_payload", side_effect=HTTPException(status_code=503, detail="SQL Server offline")):
            rc = self.client.get("/module3/cases")
            self.assertEqual(rc.status_code, 200)
            self.assertIn("SQL Server Database Unavailable", rc.text)

        with patch("backend.routers.module5.get_notifications_payload", side_effect=HTTPException(status_code=503, detail="PostgreSQL offline")):
            rn = self.client.get("/module5/notifications")
            self.assertEqual(rn.status_code, 200)
            self.assertIn("PostgreSQL Database Unavailable", rn.text)

    def test_module5_admin_only_crud_visibility_and_rbac(self):
        _login_as(self.client, "INVESTIGATOR", 3, "m5_inv")
        self.assertEqual(
            self.client.post("/module5/api/notification-records", json={"reportid": 1, "notif_type": "T", "message": "M"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/module3/api/investigators", json={"investigatorName": "A", "email": "a@example.my", "position": "Inv"}).status_code,
            403,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
