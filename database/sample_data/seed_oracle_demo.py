"""
Safe, explicit-approval seeding script for FraudShieldMY (Module 1 & Module 4).

Default mode is DRY RUN (no database changes are made).
To insert fictional Malaysian demo records into Oracle, pass --apply explicitly:

    python database/sample_data/seed_oracle_demo.py
    python database/sample_data/seed_oracle_demo.py --apply --demo-password YourTempPassword1

All accounts, phone numbers, bank accounts, emails, and websites are fictional.
No real personal information is used.
"""

import argparse
import os
import sys
from datetime import date, datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.auth.security import hash_password
from database.oracle_connection import get_oracle_connection

DEMO_USERS = [
    ("Nur Aina Binti Rahman", "aina_demo", "aina.demo@fraudshield.example.my", "+60120001101", "ACTIVE"),
    ("Daniel Lim Wei Jie", "daniel_demo", "daniel.demo@fraudshield.example.my", "+60130001102", "ACTIVE"),
    ("Kavitha A/P Nair", "kavitha_demo", "kavitha.demo@fraudshield.example.my", "+60160001103", "INACTIVE"),
    ("Muhammad Hakimi bin Yusof", "hakimi_demo", "hakimi.demo@fraudshield.example.my", "+60190001104", "SUSPENDED"),
]

DEMO_STAFF = [
    ("Farah Adibah binti Ismail", "admin_demo", "admin.demo@fraudshield.example.my", "ADMIN", "Platform Operations", "System Administrator"),
    ("Imran Zulkifli", "inv_imran", "imran.demo@fraudshield.example.my", "INVESTIGATOR", "Cyber Fraud Unit", "Senior Investigator"),
    ("Siti Hajar binti Mansor", "inv_hajar", "hajar.demo@fraudshield.example.my", "INVESTIGATOR", "Digital Evidence Unit", "Evidence Officer"),
]

DEMO_EVIDENCE_TYPES = [
    ("Bank Transaction Receipt", "DuitNow, FPX, or ATM transfer slips submitted by victims."),
    ("WhatsApp Chat Screenshot", "Screenshots of scammer conversations over WhatsApp or Telegram."),
    ("Phishing Website Capture", "Screenshots or HTML captures of fake banking and parcel portals."),
    ("SMS Scam Message", "Fraudulent SMS alerts claiming tax arrears or parcel delivery fees."),
    ("Voice Call Recording", "Audio recordings of Macau Scam impersonation calls."),
]

# Each entry creates 1 VERIFICATION_REQUEST and 1 linked SUSPICIOUS entity (1-to-1 Oracle schema)
DEMO_VERIFICATIONS_AND_ENTITIES = [
    {
        "report_id": 101,
        "staff_username": "inv_imran",
        "request_status": "VERIFIED",
        "notes": "Confirmed Macau Scam impersonating LHDN Melaka branch.",
        "suspicious_type": "PHONE_NUMBER",
        "suspicious_value": "+60190001122",
        "verification_status": "VERIFIED",
        "risk_level": "HIGH",
        "current_status": "BLOCKED",
    },
    {
        "report_id": 102,
        "staff_username": "inv_imran",
        "request_status": "VERIFIED",
        "notes": "Fictional mule bank account linked to fake gadget online shopping listings.",
        "suspicious_type": "BANK_ACCOUNT",
        "suspicious_value": "MULE-9900-1122-3344",
        "verification_status": "VERIFIED",
        "risk_level": "CRITICAL",
        "current_status": "BLOCKED",
    },
    {
        "report_id": 103,
        "staff_username": "inv_hajar",
        "request_status": "IN_REVIEW",
        "notes": "Suspected parcel-fee phishing URL targeting Klang Valley shoppers.",
        "suspicious_type": "WEBSITE",
        "suspicious_value": "https://my-parcel-fee-demo.example",
        "verification_status": "IN_REVIEW",
        "risk_level": "HIGH",
        "current_status": "UNDER_REVIEW",
    },
    {
        "report_id": 104,
        "staff_username": "inv_hajar",
        "request_status": "PENDING",
        "notes": "Reported Telegram investment group promising 30% daily returns.",
        "suspicious_type": "BANK_ACCOUNT",
        "suspicious_value": "MULE-8800-5566-7788",
        "verification_status": "PENDING",
        "risk_level": "MEDIUM",
        "current_status": "UNDER_REVIEW",
    },
]

DEMO_EVIDENCE = [
    ("Bank Transaction Receipt", 101, "DuitNow Receipt - Fake Tax Payment", "Fictional RM 1,200 DuitNow slip submitted for demonstration.", date(2026, 12, 10)),
    ("WhatsApp Chat Screenshot", 102, "Fake Gadget Seller Chat Log", "Fictional chat showing seller requesting deposit before blocking buyer.", date(2026, 12, 12)),
    ("Phishing Website Capture", 103, "Fake Parcel Fee Portal Snapshot", "Captured landing screen asking for card OTP verification.", date(2026, 12, 15)),
    ("SMS Scam Message", 104, "Investment Promo SMS Broadcast", "Screenshot of unsolicited SMS advertising guaranteed daily profits.", date(2026, 12, 18)),
]


def print_plan():
    print("=== FraudShieldMY Demo Seed Plan (Fictional Malaysian Data) ===")
    print(f"  Users to ensure           : {len(DEMO_USERS)}")
    print(f"  Staff to ensure           : {len(DEMO_STAFF)}")
    print(f"  Evidence types to ensure  : {len(DEMO_EVIDENCE_TYPES)}")
    print(f"  Verification + entities   : {len(DEMO_VERIFICATIONS_AND_ENTITIES)}")
    print(f"  Evidence metadata records : {len(DEMO_EVIDENCE)}")


def apply_seed(demo_password: str):
    if len(demo_password) < 8 or not any(c.isdigit() for c in demo_password):
        raise SystemExit("Demo password must be at least 8 characters and include at least one digit.")

    pw_hash = hash_password(demo_password)
    conn = get_oracle_connection()
    cur = conn.cursor()
    try:
        # 1. Users
        inserted_users = 0
        for full_name, username, email, phone, status in DEMO_USERS:
            cur.execute(
                "SELECT 1 FROM USER_ACCOUNT WHERE LOWER(USERNAME) = :u OR LOWER(EMAIL) = :e",
                {"u": username.lower(), "e": email.lower()},
            )
            if cur.fetchone():
                continue
            cur.execute(
                """
                INSERT INTO USER_ACCOUNT (FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, PHONE_NUMBER, ACCOUNT_STATUS)
                VALUES (:full_name, :username, :email, :pw, :phone, :status)
                """,
                {
                    "full_name": full_name,
                    "username": username,
                    "email": email,
                    "pw": pw_hash,
                    "phone": phone,
                    "status": status,
                },
            )
            inserted_users += 1

        # 2. Staff
        staff_map = {}
        inserted_staff = 0
        for full_name, username, email, role, dept, pos in DEMO_STAFF:
            cur.execute(
                "SELECT STAFF_ID FROM STAFF WHERE LOWER(USERNAME) = :u OR LOWER(EMAIL) = :e",
                {"u": username.lower(), "e": email.lower()},
            )
            existing = cur.fetchone()
            if existing:
                staff_map[username] = int(existing[0])
                continue
            id_var = cur.var(int)
            cur.execute(
                """
                INSERT INTO STAFF (FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, STAFF_ROLE, DEPARTMENT, POSITION)
                VALUES (:full_name, :username, :email, :pw, :role, :dept, :pos)
                RETURNING STAFF_ID INTO :new_id
                """,
                {
                    "full_name": full_name,
                    "username": username,
                    "email": email,
                    "pw": pw_hash,
                    "role": role,
                    "dept": dept,
                    "pos": pos,
                    "new_id": id_var,
                },
            )
            staff_map[username] = int(id_var.getvalue()[0])
            inserted_staff += 1

        # 3. Evidence Types
        type_map = {}
        inserted_types = 0
        for type_name, desc in DEMO_EVIDENCE_TYPES:
            cur.execute(
                "SELECT EVIDENCE_TYPE_ID FROM EVIDENCE_TYPE WHERE LOWER(TYPE_NAME) = :t",
                {"t": type_name.lower()},
            )
            existing = cur.fetchone()
            if existing:
                type_map[type_name] = int(existing[0])
                continue
            id_var = cur.var(int)
            cur.execute(
                """
                INSERT INTO EVIDENCE_TYPE (TYPE_NAME, DESCRIPTION)
                VALUES (:t, :d)
                RETURNING EVIDENCE_TYPE_ID INTO :new_id
                """,
                {"t": type_name, "d": desc, "new_id": id_var},
            )
            type_map[type_name] = int(id_var.getvalue()[0])
            inserted_types += 1

        # 4. Verification Requests + Suspicious Entities
        inserted_entities = 0
        for item in DEMO_VERIFICATIONS_AND_ENTITIES:
            cur.execute(
                "SELECT 1 FROM SUSPICIOUS WHERE SUSPICIOUS_VALUE = :v",
                {"v": item["suspicious_value"]},
            )
            if cur.fetchone():
                continue
            staff_id = staff_map[item["staff_username"]]
            req_var = cur.var(int)
            cur.execute(
                """
                INSERT INTO VERIFICATION_REQUEST (REPORT_ID, STAFF_ID, VERIFICATION_NOTES, REQUEST_STATUS, VERIFIED_DATE)
                VALUES (:rpt, :sid, :notes, :status, :vdate)
                RETURNING REQUEST_ID INTO :new_id
                """,
                {
                    "rpt": item["report_id"],
                    "sid": staff_id,
                    "notes": item["notes"],
                    "status": item["request_status"],
                    "vdate": datetime.now() if item["request_status"] == "VERIFIED" else None,
                    "new_id": req_var,
                },
            )
            req_id = int(req_var.getvalue()[0])
            cur.execute(
                """
                INSERT INTO SUSPICIOUS (REQUEST_ID, SUSPICIOUS_TYPE, SUSPICIOUS_VALUE, VERIFICATION_STATUS, RISK_LEVEL, CURRENT_STATUS)
                VALUES (:rid, :stype, :sval, :vstat, :risk, :cstat)
                """,
                {
                    "rid": req_id,
                    "stype": item["suspicious_type"],
                    "sval": item["suspicious_value"],
                    "vstat": item["verification_status"],
                    "risk": item["risk_level"],
                    "cstat": item["current_status"],
                },
            )
            inserted_entities += 1

        # 5. Evidence metadata records (no binary files created)
        inserted_ev = 0
        for type_name, report_id, name, desc, ev_date in DEMO_EVIDENCE:
            cur.execute(
                "SELECT 1 FROM EVIDENCE WHERE EVIDENCE_NAME = :n AND REPORT_ID = :r",
                {"n": name, "r": report_id},
            )
            if cur.fetchone():
                continue
            cur.execute(
                """
                INSERT INTO EVIDENCE (EVIDENCE_TYPE_ID, REPORT_ID, EVIDENCE_NAME, EVIDENCE_DESCRIPTION, EVIDENCE_DATE, EVIDENCE_FILE_PATH)
                VALUES (:tid, :rid, :name, :desc, :dt, NULL)
                """,
                {
                    "tid": type_map[type_name],
                    "rid": report_id,
                    "name": name,
                    "desc": desc,
                    "dt": ev_date,
                },
            )
            inserted_ev += 1

        conn.commit()
        print("\nSeed completed successfully:")
        print(f"  Inserted users            : {inserted_users}")
        print(f"  Inserted staff            : {inserted_staff}")
        print(f"  Inserted evidence types   : {inserted_types}")
        print(f"  Inserted req + entities   : {inserted_entities}")
        print(f"  Inserted evidence records : {inserted_ev}")
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="FraudShieldMY Oracle demo seed script (dry run by default).")
    parser.add_argument("--apply", action="store_true", help="Explicitly insert fictional demo records into Oracle.")
    parser.add_argument(
        "--demo-password",
        default=os.getenv("DEMO_SEED_PASSWORD", ""),
        help="Temporary password hashed with Argon2id for seeded accounts (or set DEMO_SEED_PASSWORD env var).",
    )
    args = parser.parse_args()

    print_plan()
    if not args.apply:
        print("\nDRY RUN ONLY: No database changes were made.")
        print("Re-run with --apply --demo-password <YourTempPassword> after explicit approval.")
        return

    if not args.demo_password:
        raise SystemExit("Please provide --demo-password or set DEMO_SEED_PASSWORD when using --apply.")

    apply_seed(args.demo_password)


if __name__ == "__main__":
    main()
