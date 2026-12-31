-- =====================================================================
-- FraudShieldMY - Fictional Malaysian Demo Data (SQL REFERENCE ONLY)
--
-- WARNING:
--   Do NOT run this script automatically in production.
--   All names, phone numbers, bank accounts, emails, and websites below
--   are 100% fictional examples for university demonstration.
--
--   For runnable accounts with real Argon2id password hashes, use:
--     python database/sample_data/seed_oracle_demo.py          (dry run)
--     python database/sample_data/seed_oracle_demo.py --apply  (inserts)
-- =====================================================================

-- Example Evidence Types (Module 4)
-- INSERT INTO EVIDENCE_TYPE (TYPE_NAME, DESCRIPTION) VALUES ('WhatsApp Chat Screenshot', 'Screenshots of scammer conversations over WhatsApp or Telegram.');
-- INSERT INTO EVIDENCE_TYPE (TYPE_NAME, DESCRIPTION) VALUES ('Phishing Website Capture', 'Captured webpage screenshots or URLs of fake banking portals.');
-- INSERT INTO EVIDENCE_TYPE (TYPE_NAME, DESCRIPTION) VALUES ('SMS Scam Message', 'Screenshots of fraudulent SMS messages claiming parcel or tax penalties.');
-- INSERT INTO EVIDENCE_TYPE (TYPE_NAME, DESCRIPTION) VALUES ('Voice Call Recording', 'Recorded scam calls impersonating LHDN, PDRM, or commercial banks.');

-- Example Suspicious Entities (Module 1) - Malaysian fictional formats
-- PHONE_NUMBER: +60190001122 (fake LHDN impersonator)
-- PHONE_NUMBER: +60110009988 (fake PosLaju parcel fee scam)
-- BANK_ACCOUNT: 9900-1122-3344 (fictional mule account - Online Shopping Scam)
-- BANK_ACCOUNT: 8800-5566-7788 (fictional mule account - Investment Scam)
-- WEBSITE:      https://my-parcel-fee-demo.example (fictional phishing domain)
-- WEBSITE:      https://fast-profit-gold-demo.example (fictional investment scam domain)

-- Example Verification Requests & Evidence records use logical REPORT_IDs
-- (e.g., 101, 102, 103, 104) referencing Adlina's MySQL FRAUD_REPORT table.
