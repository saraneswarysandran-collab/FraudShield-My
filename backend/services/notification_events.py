"""
Event-Driven Notification Helpers for FraudShieldMY (Stage 6C).

All helpers call `emit_notification()` from `notification_service.py` (single source of truth),
use deterministic recipient-scoped `event_key` values, resolve real cross-DB owners safely,
omit sensitive payloads (no passwords, tokens, filenames, paths, or private descriptions),
and fail safely so PostgreSQL outages never break primary business operations.
"""

import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from backend.services.notification_service import (
    build_event_key,
    emit_notification,
    resolve_mysql_report_owner_id,
    resolve_oracle_staff_for_sqlserver_investigator,
)

logger = logging.getLogger("fraudshield.notification_events")


def _safe_emit(**kwargs: Any) -> dict[str, Any] | None:
    try:
        return emit_notification(**kwargs)
    except Exception as exc:
        logger.warning("Event notification skipped (%s).", type(exc).__name__)
        return None


# ==========================================================
# AUTH / USER REGISTRATION
# ==========================================================

def notify_user_registered(user_id: int) -> None:
    """Notify ADMIN when a new public user account is registered."""
    _safe_emit(
        recipient_role="ADMIN",
        notif_type="User Registered",
        title="New Public Account Registered",
        message=f"A new public user account (#{int(user_id)}) has been registered.",
        priority="Low",
        target_url="/manage/users",
        source_module="Auth",
        event_key=build_event_key("auth", user_id, "registered", "ADMIN", "all"),
    )


# ==========================================================
# MODULE 1 — VERIFICATION REQUESTS & SUSPICIOUS ENTITIES
# ==========================================================

def notify_verification_request_created(
    *,
    request_id: int,
    report_id: int | None,
    assigned_staff_id: int | None,
    acting_user: dict[str, Any],
) -> None:
    # USER receipt (when submitted by a public user, or owner resolved from MySQL report)
    owner_user_id = (
        int(acting_user["user_id"])
        if acting_user.get("role") == "USER"
        else resolve_mysql_report_owner_id(report_id)
    )
    if owner_user_id:
        _safe_emit(
            recipient_role="USER",
            user_id=owner_user_id,
            reportid=report_id,
            notif_type="Verification Submitted",
            title="Verification Request Submitted",
            message=f"Your verification request (#VR-{request_id}) has been received and is pending review.",
            priority="Normal",
            target_url="/manage/verifications",
            source_module="Module 1",
            event_key=build_event_key("m1", request_id, "vr_created", "USER", owner_user_id),
        )

    # INVESTIGATOR (private assignment when staff_id exists, else explicit broadcast)
    if assigned_staff_id and int(assigned_staff_id) > 0:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=int(assigned_staff_id),
            is_broadcast=False,
            reportid=report_id,
            notif_type="Verification Assigned",
            title="Verification Request Assigned",
            message=f"Verification request #VR-{request_id} has been assigned to you for review.",
            priority="Normal",
            target_url="/manage/verifications",
            source_module="Module 1",
            event_key=build_event_key("m1", request_id, "vr_assigned", "INVESTIGATOR", int(assigned_staff_id)),
        )
    else:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            is_broadcast=True,
            reportid=report_id,
            notif_type="Verification Review",
            title="New Verification Request",
            message=f"Verification request #VR-{request_id} requires investigator review.",
            priority="Normal",
            target_url="/manage/verifications",
            source_module="Module 1",
            event_key=build_event_key("m1", request_id, "vr_review", "INVESTIGATOR", "all"),
        )

    # ADMIN notification
    _safe_emit(
        recipient_role="ADMIN",
        reportid=report_id,
        notif_type="Verification Request",
        title="New Verification Request Submitted",
        message=f"Verification request #VR-{request_id} was submitted.",
        priority="Normal",
        target_url="/manage/verifications",
        source_module="Module 1",
        event_key=build_event_key("m1", request_id, "vr_created", "ADMIN", "all"),
    )


def notify_verification_request_updated(
    *,
    request_id: int,
    report_id: int | None,
    new_status: str | None,
    staff_id: int | None,
) -> None:
    status_label = (new_status or "UPDATED").strip().upper()
    slug = status_label.lower().replace(" ", "_")
    is_info_req = "INFO" in status_label or "MORE" in status_label
    prio = "High" if status_label in ("ESCALATED", "REJECTED", "VERIFIED") or is_info_req else "Normal"

    owner_user_id = resolve_mysql_report_owner_id(report_id)
    if owner_user_id:
        _safe_emit(
            recipient_role="USER",
            user_id=owner_user_id,
            reportid=report_id,
            notif_type="Info Requested" if is_info_req else "Verification Updated",
            title="Additional Information Needed" if is_info_req else "Verification Request Updated",
            message=f"Verification request #VR-{request_id} status is now {status_label.replace('_', ' ')}.",
            priority=prio,
            target_url="/manage/verifications",
            source_module="Module 1",
            event_key=build_event_key("m1", request_id, f"vr_{slug}", "USER", owner_user_id),
        )

    if staff_id and int(staff_id) > 0:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=int(staff_id),
            is_broadcast=False,
            reportid=report_id,
            notif_type="Verification Updated",
            title="Verification Request Updated",
            message=f"Verification request #VR-{request_id} updated to {status_label.replace('_', ' ')}.",
            priority=prio,
            target_url="/manage/verifications",
            source_module="Module 1",
            event_key=build_event_key("m1", request_id, f"vr_{slug}", "INVESTIGATOR", int(staff_id)),
        )

    if status_label in ("ESCALATED", "FLAGGED", "REJECTED"):
        _safe_emit(
            recipient_role="ADMIN",
            reportid=report_id,
            notif_type="Critical Verification",
            title="Critical Verification Alert",
            message=f"Verification request #VR-{request_id} is marked {status_label.replace('_', ' ')}.",
            priority="High",
            target_url="/manage/verifications",
            source_module="Module 1",
            event_key=build_event_key("m1", request_id, f"vr_{slug}", "ADMIN", "all"),
        )


def notify_suspicious_entity_flagged(
    *,
    suspicious_id: int,
    report_id: int | None,
    risk_level: str | None,
    suspicious_type: str | None,
) -> None:
    level = (risk_level or "").strip().upper()
    if level not in ("HIGH", "CRITICAL"):
        return
    etype = (suspicious_type or "Entity").replace("_", " ").title()
    prio = "Critical" if level == "CRITICAL" else "High"

    _safe_emit(
        recipient_role="ADMIN",
        reportid=report_id,
        notif_type="High Risk Entity",
        title=f"{level.title()} Risk Entity Flagged",
        message=f"Suspicious {etype} (#SE-{suspicious_id}) was flagged with {level} risk.",
        priority=prio,
        target_url="/manage/suspicious",
        source_module="Module 1",
        event_key=build_event_key("m1", suspicious_id, f"risk_{level.lower()}", "ADMIN", "all"),
    )


# ==========================================================
# MODULE 2 — FRAUD INCIDENT REPORTING
# ==========================================================

def notify_fraud_report_created(
    *,
    report_id: int,
    owner_user_id: int | None,
    loss_amount: Any = 0,
    data_source: str = "live",
) -> None:
    if data_source == "demo":
        return
    try:
        high_loss = Decimal(str(loss_amount or 0)) >= Decimal("10000")
    except Exception:
        high_loss = False

    if owner_user_id and int(owner_user_id) > 0:
        _safe_emit(
            recipient_role="USER",
            user_id=int(owner_user_id),
            reportid=report_id,
            notif_type="Report Submitted",
            title="Fraud Report Received",
            message=f"Your fraud report (#FR-{report_id}) was submitted successfully and is pending review.",
            priority="Normal",
            target_url="/module2/reports",
            source_module="Module 2",
            event_key=build_event_key("m2", report_id, "submitted", "USER", int(owner_user_id)),
        )

    _safe_emit(
        recipient_role="INVESTIGATOR",
        is_broadcast=True,
        reportid=report_id,
        notif_type="New Report",
        title="New Fraud Report for Investigation",
        message=f"Fraud report #FR-{report_id} has been submitted and awaits investigation.",
        priority="High" if high_loss else "Normal",
        target_url="/module2/reports",
        source_module="Module 2",
        event_key=build_event_key("m2", report_id, "submitted", "INVESTIGATOR", "all"),
    )

    _safe_emit(
        recipient_role="ADMIN",
        reportid=report_id,
        notif_type="High Priority Report" if high_loss else "New Report",
        title="High-Loss Fraud Report Submitted" if high_loss else "New Fraud Report Submitted",
        message=f"Fraud report #FR-{report_id} was submitted" + (" (high declared loss)." if high_loss else "."),
        priority="High" if high_loss else "Normal",
        target_url="/module2/reports",
        source_module="Module 2",
        event_key=build_event_key("m2", report_id, "submitted", "ADMIN", "all"),
    )


def notify_fraud_report_status_changed(
    *,
    report_id: int,
    owner_user_id: int | None,
    new_status: str,
    assigned_staff_id: int | None = None,
    data_source: str = "live",
) -> None:
    if data_source == "demo":
        return
    status_label = (new_status or "Updated").strip()
    slug = status_label.lower().replace(" ", "_")
    is_info_req = "info" in slug or "need" in slug
    prio = "High" if slug in ("verified", "rejected", "resolved", "completed") or is_info_req else "Normal"

    if owner_user_id and int(owner_user_id) > 0:
        _safe_emit(
            recipient_role="USER",
            user_id=int(owner_user_id),
            reportid=report_id,
            notif_type="Info Requested" if is_info_req else "Report Status",
            title="Additional Information Needed" if is_info_req else "Fraud Report Status Updated",
            message=f"Your fraud report (#FR-{report_id}) status changed to {status_label}.",
            priority=prio,
            target_url="/module2/reports",
            source_module="Module 2",
            event_key=build_event_key("m2", report_id, f"status_{slug}", "USER", int(owner_user_id)),
        )

    if assigned_staff_id and int(assigned_staff_id) > 0:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=int(assigned_staff_id),
            is_broadcast=False,
            reportid=report_id,
            notif_type="Report Updated",
            title="Fraud Report Updated",
            message=f"Fraud report #FR-{report_id} is now marked {status_label}.",
            priority="Normal",
            target_url="/module2/reports",
            source_module="Module 2",
            event_key=build_event_key("m2", report_id, f"status_{slug}", "INVESTIGATOR", int(assigned_staff_id)),
        )


# ==========================================================
# MODULE 3 — CASE & INVESTIGATION MANAGEMENT
# ==========================================================

def notify_case_created(
    *,
    case_id: int,
    report_id: int | None,
    sqlserver_investigator_id: int | None,
    data_source: str = "live",
) -> None:
    if data_source == "demo":
        return

    oracle_staff_id = resolve_oracle_staff_for_sqlserver_investigator(sqlserver_investigator_id)
    if oracle_staff_id:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=oracle_staff_id,
            is_broadcast=False,
            reportid=report_id,
            notif_type="Case Assigned",
            title="New Case Assigned",
            message=f"Investigation case #{case_id} (Report #{report_id}) has been assigned to you.",
            priority="High",
            target_url=f"/module3/cases/{case_id}",
            source_module="Module 3",
            event_key=build_event_key("m3", case_id, "assigned", "INVESTIGATOR", oracle_staff_id),
        )
    else:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            is_broadcast=True,
            reportid=report_id,
            notif_type="Case Opened",
            title="New Investigation Case Opened",
            message=f"Investigation case #{case_id} (Report #{report_id}) was created.",
            priority="Normal",
            target_url=f"/module3/cases/{case_id}",
            source_module="Module 3",
            event_key=build_event_key("m3", case_id, "created", "INVESTIGATOR", "all"),
        )

    _safe_emit(
        recipient_role="ADMIN",
        reportid=report_id,
        notif_type="Case Created",
        title="New Investigation Case Created",
        message=f"Investigation case #{case_id} (Report #{report_id}) has been opened.",
        priority="Normal",
        target_url=f"/module3/cases/{case_id}",
        source_module="Module 3",
        event_key=build_event_key("m3", case_id, "created", "ADMIN", "all"),
    )

    owner_user_id = resolve_mysql_report_owner_id(report_id)
    if owner_user_id:
        _safe_emit(
            recipient_role="USER",
            user_id=owner_user_id,
            reportid=report_id,
            notif_type="Case Opened",
            title="Investigation Started",
            message=f"An investigation case (#{case_id}) has been opened for your report (#FR-{report_id}).",
            priority="Normal",
            target_url="/module2/reports",
            source_module="Module 3",
            event_key=build_event_key("m3", case_id, "opened", "USER", owner_user_id),
        )


def notify_case_status_changed(
    *,
    case_id: int | str,
    report_id: int | None,
    sqlserver_investigator_id: int | None,
    new_status: str,
    data_source: str = "live",
) -> None:
    if data_source == "demo":
        return
    status_label = (new_status or "Updated").strip()
    slug = status_label.lower().replace(" ", "_")
    is_closed = "close" in slug or "complete" in slug
    prio = "High" if is_closed else "Normal"

    oracle_staff_id = resolve_oracle_staff_for_sqlserver_investigator(sqlserver_investigator_id)
    if oracle_staff_id:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=oracle_staff_id,
            is_broadcast=False,
            reportid=report_id,
            notif_type="Case Status",
            title="Case Status Updated",
            message=f"Case #{case_id} status changed to {status_label}.",
            priority=prio,
            target_url=f"/module3/cases/{case_id}",
            source_module="Module 3",
            event_key=build_event_key("m3", case_id, f"status_{slug}", "INVESTIGATOR", oracle_staff_id),
        )

    owner_user_id = resolve_mysql_report_owner_id(report_id)
    if owner_user_id:
        _safe_emit(
            recipient_role="USER",
            user_id=owner_user_id,
            reportid=report_id,
            notif_type="Investigation Completed" if is_closed else "Case Update",
            title="Investigation Completed" if is_closed else "Case Status Updated",
            message=(
                f"The investigation for your report (#FR-{report_id}) has been completed."
                if is_closed
                else f"Case #{case_id} for your report (#FR-{report_id}) is now {status_label}."
            ),
            priority=prio,
            target_url="/module2/reports",
            source_module="Module 3",
            event_key=build_event_key("m3", case_id, f"status_{slug}", "USER", owner_user_id),
        )

    if is_closed:
        _safe_emit(
            recipient_role="ADMIN",
            reportid=report_id,
            notif_type="Case Completed",
            title="Investigation Case Closed",
            message=f"Investigation case #{case_id} has been marked {status_label}.",
            priority="Normal",
            target_url=f"/module3/cases/{case_id}",
            source_module="Module 3",
            event_key=build_event_key("m3", case_id, f"status_{slug}", "ADMIN", "all"),
        )


def notify_progress_updated(
    *,
    progress_id: int | str,
    case_id: int | str,
    report_id: int | None,
    sqlserver_investigator_id: int | None,
    progress_status: str,
    data_source: str = "live",
) -> None:
    if data_source == "demo":
        return
    slug = (progress_status or "updated").strip().lower().replace(" ", "_")
    oracle_staff_id = resolve_oracle_staff_for_sqlserver_investigator(sqlserver_investigator_id)
    if oracle_staff_id:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=oracle_staff_id,
            is_broadcast=False,
            reportid=report_id,
            notif_type="Progress Update",
            title="Investigation Progress Recorded",
            message=f"Progress update (#{progress_id}) for case #{case_id} is {progress_status}.",
            priority="Normal",
            target_url="/module3/investigation-progress",
            source_module="Module 3",
            event_key=build_event_key("m3", progress_id, f"prog_{slug}", "INVESTIGATOR", oracle_staff_id),
        )
    owner_user_id = resolve_mysql_report_owner_id(report_id)
    if owner_user_id:
        _safe_emit(
            recipient_role="USER",
            user_id=owner_user_id,
            reportid=report_id,
            notif_type="Case Progress",
            title="Investigation Progress Updated",
            message=f"A new investigation update ({progress_status}) was posted for your report (#FR-{report_id}).",
            priority="Normal",
            target_url="/module2/reports",
            source_module="Module 3",
            event_key=build_event_key("m3", progress_id, f"prog_{slug}", "USER", owner_user_id),
        )


# ==========================================================
# MODULE 4 — EVIDENCE MANAGEMENT
# Never expose filenames, file paths, or file contents!
# ==========================================================

def notify_evidence_event(
    *,
    evidence_id: int,
    report_id: int | None,
    action: str,  # "uploaded" | "updated" | "removed"
) -> None:
    safe_action = action.strip().lower()
    title_map = {
        "uploaded": "New Evidence Submitted",
        "updated": "Evidence Record Updated",
        "removed": "Evidence Record Removed",
    }
    prio = "High" if safe_action == "removed" else "Normal"
    title = title_map.get(safe_action, "Evidence Update")

    _safe_emit(
        recipient_role="INVESTIGATOR",
        is_broadcast=True,
        reportid=report_id,
        notif_type="Evidence Update",
        title=title,
        message=f"Evidence record #EV-{evidence_id} for Report #{report_id} was {safe_action}.",
        priority=prio,
        target_url="/manage/evidence",
        source_module="Module 4",
        event_key=build_event_key("m4", evidence_id, safe_action, "INVESTIGATOR", "all"),
    )

    if safe_action in ("uploaded", "removed"):
        _safe_emit(
            recipient_role="ADMIN",
            reportid=report_id,
            notif_type="Evidence Alert" if safe_action == "removed" else "Evidence Submitted",
            title=title,
            message=f"Evidence record #EV-{evidence_id} for Report #{report_id} was {safe_action}.",
            priority=prio,
            target_url="/manage/evidence",
            source_module="Module 4",
            event_key=build_event_key("m4", evidence_id, safe_action, "ADMIN", "all"),
        )

    owner_user_id = resolve_mysql_report_owner_id(report_id)
    if owner_user_id and safe_action == "uploaded":
        _safe_emit(
            recipient_role="USER",
            user_id=owner_user_id,
            reportid=report_id,
            notif_type="Evidence Update",
            title="Evidence Recorded for Your Report",
            message=f"Supporting evidence has been logged for your fraud report (#FR-{report_id}).",
            priority="Normal",
            target_url="/module2/reports",
            source_module="Module 4",
            event_key=build_event_key("m4", evidence_id, safe_action, "USER", owner_user_id),
        )


# ==========================================================
# MODULE 5 — FRAUD ANALYTICS & ALERT MANAGEMENT
# Only emit meaningful high-risk / confirmed fraud alerts.
# Uses deterministic event_key values distinct from manual rows (event_key IS NULL).
# ==========================================================

def notify_module5_alert(
    *,
    notif_id: int,
    report_id: int | None,
    notif_type: str | None,
    staff_id: int | None = None,
) -> None:
    """
    Notify USER / INVESTIGATOR / ADMIN when a meaningful Module 5 alert
    (critical, high-priority, confirmed fraud, or pattern alert) is recorded.
    """
    raw_type = (notif_type or "").strip()
    lower = raw_type.lower()
    if not any(tok in lower for tok in ("critical", "high", "confirmed", "pattern", "alert", "warning")):
        return

    is_critical = "critical" in lower
    prio = "Critical" if is_critical else "High"
    safe_type = raw_type[:50] or "Fraud Alert"
    report_ref = f" for Report #FR-{report_id}" if report_id else ""

    # ADMIN alert
    _safe_emit(
        recipient_role="ADMIN",
        reportid=report_id,
        notif_type=safe_type,
        title="Critical Fraud Alert" if is_critical else "High-Priority Fraud Alert",
        message=f"Alert #AL-{notif_id} ({safe_type}) has been raised{report_ref}.",
        priority=prio,
        target_url="/module5/notifications",
        source_module="Module 5",
        event_key=build_event_key("m5", notif_id, "alert", "ADMIN", "all"),
    )

    # INVESTIGATOR alert (private if staff_id given, else explicit broadcast)
    if staff_id and int(staff_id) > 0:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            staffid=int(staff_id),
            is_broadcast=False,
            reportid=report_id,
            notif_type=safe_type,
            title="Investigation Fraud Alert",
            message=f"Alert #AL-{notif_id} ({safe_type}) requires your attention{report_ref}.",
            priority=prio,
            target_url="/module5/notifications",
            source_module="Module 5",
            event_key=build_event_key("m5", notif_id, "alert", "INVESTIGATOR", int(staff_id)),
        )
    else:
        _safe_emit(
            recipient_role="INVESTIGATOR",
            is_broadcast=True,
            reportid=report_id,
            notif_type=safe_type,
            title="Fraud Pattern Alert",
            message=f"Fraud alert #AL-{notif_id} ({safe_type}) was raised{report_ref}.",
            priority=prio,
            target_url="/module5/notifications",
            source_module="Module 5",
            event_key=build_event_key("m5", notif_id, "alert", "INVESTIGATOR", "all"),
        )

    # USER alert only when confirmed / critical and linked to their real report
    if report_id and any(tok in lower for tok in ("confirmed", "critical")):
        owner_user_id = resolve_mysql_report_owner_id(report_id)
        if owner_user_id:
            _safe_emit(
                recipient_role="USER",
                user_id=owner_user_id,
                reportid=report_id,
                notif_type="Confirmed Fraud Alert",
                title="Important Alert on Your Report",
                message=f"A confirmed fraud alert has been issued regarding your report (#FR-{report_id}).",
                priority="High",
                target_url="/module2/reports",
                source_module="Module 5",
                event_key=build_event_key("m5", notif_id, "confirmed_alert", "USER", owner_user_id),
            )


# ==========================================================
# SYSTEM / DATABASE HEALTH (HOURLY DEDUPLICATED)
# ==========================================================

def notify_db_health_failure(db_name: str, error_type: str) -> None:
    """Emit at most one ADMIN system alert per hour per disconnected database."""
    hour_bucket = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H")
    slug = db_name.lower().replace(" ", "_")
    _safe_emit(
        recipient_role="ADMIN",
        notif_type="System Alert",
        title=f"{db_name} Database Unreachable",
        message=f"Health check detected {db_name} is disconnected ({error_type}).",
        priority="Critical",
        target_url="/admin/dashboard",
        source_module="System",
        event_key=build_event_key("sys", f"db_{slug}", hour_bucket, "ADMIN", "all"),
    )
