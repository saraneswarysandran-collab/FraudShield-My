
-- ==================================================
-- FraudShieldMY
-- Module 5: Fraud Analytics & Alert Management
-- Database: PostgreSQL
-- Purpose: Simulated sample data for isolated testing
-- ==================================================

-- Run only in a separate test database.
-- External IDs below are fictional placeholders.

BEGIN;

-- 1. FRAUD_NOTIFICATION

INSERT INTO fraud_notification (
    staffid,
    reportid,
    notif_type,
    message,
    is_read,
    notification_status,
    resolved_at
)
VALUES
(
    NULL,
    900001,
    'Verification',
    'TEST: Suspicious phone number reported.',
    FALSE,
    'Active',
    NULL
),
(
    900001,
    900002,
    'Investigation',
    'TEST: Online shopping scam requires investigation.',
    TRUE,
    'Active',
    NULL
);

-- 2. FRAUD_NOTIFICATION and NEUTRALIZED

WITH resolved_notification AS (
    INSERT INTO fraud_notification (
        staffid,
        reportid,
        notif_type,
        message,
        is_read,
        notification_status,
        resolved_at
    )
    VALUES (
        900001,
        900003,
        'Verification',
        'TEST: Suspicious entity verified and resolved.',
        TRUE,
        'Resolved',
        CURRENT_TIMESTAMP
    )
    RETURNING notif_id
)
INSERT INTO neutralized (
    notif_id,
    suspiciousid,
    caseid,
    action_taken,
    staffid,
    public_noted
)
SELECT
    notif_id,
    900001,
    NULL,
    'Simulated verification completed.',
    900001,
    'Simulated suspicious entity for testing only.'
FROM resolved_notification;


-- 3. FRAUD_ANALYZE

INSERT INTO fraud_analyze (
    fraudtypeid,
    total_report,
    total_loss_amount,
    total_suspicious,
    total_neutralized,
    period_type,
    period_start,
    period_end
)
VALUES
(
    900001, 15, 7500.00, 8, 3,
    'Monthly', '2026-12-01', '2027-01-01'
),
(
    900002, 10, 4200.00, 5, 2,
    'Monthly', '2026-12-01', '2027-01-01'
),
(
    900003, 7, 2100.00, 4, 1,
    'Monthly', '2026-12-01', '2027-01-01'
)
ON CONFLICT (
    fraudtypeid,
    period_type,
    period_start,
    period_end
)
DO NOTHING;

COMMIT;
