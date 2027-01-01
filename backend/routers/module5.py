from pathlib import Path
import os
import secrets
from datetime import date, datetime
from decimal import Decimal
from typing import Literal, Optional

from pydantic import BaseModel, Field

from fastapi import (
    APIRouter, Depends, Header, HTTPException, Request, Response
)
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    build_login_redirect,
    get_dashboard_for_role,
    get_session_user,
    require_api_roles,
)

from backend.services.module5_adapter import (
    get_analytics_payload,
    get_fraud_analysis_payload,
    get_notifications_payload,
    mark_alert_read,
    create_notification, list_notifications, get_notification,
    update_notification, delete_notification, resolve_notification,
    create_analytics, list_analytics, get_analytics_record,
    update_analytics, delete_analytics,
    create_neutralized, list_neutralized, get_neutralized,
    update_neutralized, delete_neutralized,
)
from backend.services.notification_events import notify_module5_alert

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(
    directory=str(BASE_DIR / "frontend" / "templates")
)

router = APIRouter(tags=["Module 5 - Fraud Analytics & Alerts"])


# ==========================================================
# AUTHENTICATION
# ==========================================================

def _require_staff_page(request: Request):
    user = get_session_user(request)

    if not user:
        return None, RedirectResponse(
            url=build_login_redirect(request, "/investigator/login"),
            status_code=303,
        )

    if user["role"] not in (ROLE_ADMIN, ROLE_INVESTIGATOR):
        return None, templates.TemplateResponse(
            request=request,
            name="errors/403.html",
            context={
                "title": "Access Denied | FraudShieldMY",
                "user": user,
                "message": (
                    "Module 5 is restricted to Investigators "
                    "and Administrators."
                ),
                "dashboard_url": get_dashboard_for_role(user["role"]),
                "active_page": "",
            },
            status_code=403,
        )

    return user, None


def verify_module5_api_key(
    x_api_key: Optional[str] = Header(default=None),
):
    expected = os.getenv("MODULE5_API_KEY")

    if not expected:
        raise HTTPException(
            status_code=503,
            detail="MODULE5_API_KEY is not configured.",
        )

    if not x_api_key or not secrets.compare_digest(
        x_api_key, expected
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key.",
        )


staff_read = Depends(
    require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)
)

admin_only = Depends(require_api_roles(ROLE_ADMIN))


# ==========================================================
# PAGE ROUTES
# ==========================================================

@router.get("/module5/analytics", response_class=HTMLResponse)
def module5_analytics_page(request: Request):
    user, resp = _require_staff_page(request)

    if resp:
        return resp

    try:
        payload = get_analytics_payload()
    except Exception as exc:
        payload = {
            "total_reports": 0,
            "pending_reports": 0,
            "verified_reports": 0,
            "most_reported_scam": "Unavailable",
            "recent_reports": [],
            "category_labels": [],
            "category_values": [],
            "status_labels": [],
            "status_values": [],
            "trend_labels": [],
            "trend_values": [],
            "data_source": "unavailable",
            "mode_note": getattr(exc, "detail", None) or "Database is currently unavailable.",
        }

    return templates.TemplateResponse(
        request=request,
        name="module5/analytics.html",
        context={
            "title": "Fraud Analytics (Module 5) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m5_analytics",
            **payload,
        },
    )


@router.get("/module5/fraud-analysis", response_class=HTMLResponse)
def module5_fraud_analysis_page(request: Request):
    user, resp = _require_staff_page(request)

    if resp:
        return resp

    try:
        payload = get_fraud_analysis_payload()
    except Exception as exc:
        payload = {
            "total_categories": 0,
            "top_category": "Unavailable",
            "total_analysed": 0,
            "category_analysis": [],
            "analysis_labels": [],
            "analysis_values": [],
            "data_source": "unavailable",
            "mode_note": getattr(exc, "detail", None) or "Database is currently unavailable.",
        }

    return templates.TemplateResponse(
        request=request,
        name="module5/fraud_analysis.html",
        context={
            "title": "Fraud Analysis (Module 5) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m5_analysis",
            **payload,
        },
    )


@router.get("/module5/notifications", response_class=HTMLResponse)
def module5_notifications_page(
    request: Request,
    search: str = "",
    notif_type: str = "",
    status: str = "",
):
    user, resp = _require_staff_page(request)

    if resp:
        return resp

    try:
        payload = get_notifications_payload(
            search=search,
            notif_type=notif_type,
            status=status,
            user=user,
        )
    except Exception as exc:
        payload = {
            "total_alerts": 0,
            "unread_alerts": 0,
            "resolved_alerts": 0,
            "alerts": [],
            "notification_types": [],
            "search": search,
            "notif_type": notif_type,
            "status": status,
            "data_source": "unavailable",
            "mode_note": getattr(exc, "detail", None) or "PostgreSQL database is currently unavailable.",
        }

    return templates.TemplateResponse(
        request=request,
        name="module5/notifications.html",
        context={
            "title": "Alert Management (Module 5) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m5_alerts",
            **payload,
        },
    )


@router.post("/module5/notifications/{alert_id}/read")
def module5_mark_alert_read(
    alert_id: int,
    request: Request,
    user: dict = Depends(
        require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)
    ),
):
    mark_alert_read(alert_id, user=user)

    return RedirectResponse(
        url="/module5/notifications",
        status_code=303,
    )


# ==========================================================
# EXISTING DASHBOARD API ROUTES
# ==========================================================

@router.get("/module5/api/analytics")
def api_module5_analytics(
    user: dict = staff_read,
):
    return get_analytics_payload()


@router.get("/module5/api/fraud-analysis")
def api_module5_fraud_analysis(
    user: dict = staff_read,
):
    return get_fraud_analysis_payload()


@router.get("/module5/api/notifications")
def api_module5_notifications(
    search: str = "",
    notif_type: str = "",
    status: str = "",
    user: dict = staff_read,
):
    return get_notifications_payload(
        search=search,
        notif_type=notif_type,
        status=status,
        user=user,
    )


@router.post("/module5/api/notifications/{alert_id}/read")
def api_module5_mark_alert_read(
    alert_id: int,
    user: dict = staff_read,
):
    result = mark_alert_read(alert_id, user=user)

    if not result["updated"]:
        raise HTTPException(
            status_code=404,
            detail="Alert not found.",
        )

    return result




# ==========================================================
# MODULE 5 CRUD REQUEST MODELS
# ==========================================================

class NotificationCreate(BaseModel):
    staffid: Optional[int] = Field(default=None, gt=0)
    reportid: int = Field(gt=0)
    notif_type: str = Field(min_length=1, max_length=50)
    message: str = Field(min_length=1)


class NotificationUpdate(BaseModel):
    staffid: Optional[int] = None
    notif_type: Optional[str] = Field(default=None, min_length=1, max_length=50)
    message: Optional[str] = Field(default=None, min_length=1)


class AnalyticsCreate(BaseModel):
    fraudtypeid: int = Field(gt=0)
    total_report: int = Field(ge=0)
    total_loss_amount: Decimal = Field(ge=0)
    total_suspicious: int = Field(ge=0)
    total_neutralized: int = Field(ge=0)
    period_type: Literal["Monthly", "Yearly"]
    period_start: date
    period_end: date


class AnalyticsUpdate(BaseModel):
    total_report: Optional[int] = Field(default=None, ge=0)
    total_loss_amount: Optional[Decimal] = Field(default=None, ge=0)
    total_suspicious: Optional[int] = Field(default=None, ge=0)
    total_neutralized: Optional[int] = Field(default=None, ge=0)


class NeutralizedCreate(BaseModel):
    notif_id: int = Field(gt=0)
    suspiciousid: int = Field(gt=0)
    caseid: Optional[int] = Field(default=None, gt=0)
    action_taken: str = Field(min_length=1)
    staffid: int = Field(gt=0)
    public_noted: Optional[str] = None


class NeutralizedUpdate(BaseModel):
    notif_id: Optional[int] = Field(default=None, gt=0)
    suspiciousid: Optional[int] = Field(default=None, gt=0)
    caseid: Optional[int] = Field(default=None, gt=0)
    action_taken: Optional[str] = Field(default=None, min_length=1)
    staffid: Optional[int] = Field(default=None, gt=0)
    public_noted: Optional[str] = None




# ==========================================================
# COMPLETE CRUD API - FRAUD NOTIFICATIONS
# ==========================================================

@router.post("/module5/api/notification-records", status_code=201)
def create_notification_record(data: NotificationCreate, user: dict = admin_only):
    try:
        result = create_notification(data.model_dump())
        if result is None:
            raise HTTPException(status_code=409, detail="Notification could not be created.")
        if isinstance(result, dict) and result.get("notif_id"):
            notify_module5_alert(
                notif_id=int(result["notif_id"]),
                report_id=result.get("reportid"),
                notif_type=result.get("notif_type"),
                staff_id=result.get("staffid"),
            )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/module5/api/notification-records")
def list_notification_records(
    search: Optional[str] = None,
    status: Optional[Literal["Active", "Resolved"]] = None,
    is_read: Optional[bool] = None,
    notif_type: Optional[str] = None,
    user: dict = staff_read,
):
    return list_notifications(search, status, is_read, notif_type, user=user)


@router.get("/module5/api/notification-records/{notif_id}")
def notification_record_detail(notif_id: int, user: dict = staff_read):
    row = get_notification(notif_id, user=user)
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return row


@router.put("/module5/api/notification-records/{notif_id}")
def edit_notification_record(notif_id: int, data: NotificationUpdate, user: dict = admin_only):
    try:
        row = update_notification(notif_id, data.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return row


@router.delete("/module5/api/notification-records/{notif_id}")
def delete_notification_record(notif_id: int, user: dict = admin_only):
    if not delete_notification(notif_id):
        raise HTTPException(status_code=404, detail="Notification not found.")
    return {"deleted": True, "notif_id": notif_id}


@router.post("/module5/api/notification-records/{notif_id}/resolve")
def resolve_notification_record(notif_id: int, user: dict = admin_only):
    row = resolve_notification(notif_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return row


# ==========================================================
# COMPLETE CRUD API - STORED FRAUD ANALYTICS
# ==========================================================

@router.post("/module5/api/analytics/records", status_code=201)
def create_analytics_record(data: AnalyticsCreate, user: dict = admin_only):
    if data.period_end <= data.period_start:
        raise HTTPException(status_code=400, detail="period_end must be after period_start.")
    return create_analytics(data.model_dump())


@router.get("/module5/api/analytics/records")
def list_analytics_records(
    period_type: Optional[Literal["Monthly", "Yearly"]] = None,
    period_start: Optional[date] = None,
    period_end: Optional[date] = None,
    user: dict = staff_read,
):
    if (period_start is None) != (period_end is None):
        raise HTTPException(status_code=400, detail="Provide both period_start and period_end.")
    if period_start and period_end and period_end <= period_start:
        raise HTTPException(status_code=400, detail="Invalid reporting period.")
    return list_analytics(period_type, period_start, period_end)


@router.get("/module5/api/analytics/records/{analyze_id}")
def analytics_record_detail(analyze_id: int, user: dict = staff_read):
    row = get_analytics_record(analyze_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analytics record not found.")
    return row


@router.put("/module5/api/analytics/records/{analyze_id}")
def edit_analytics_record(analyze_id: int, data: AnalyticsUpdate, user: dict = admin_only):
    row = update_analytics(analyze_id, data.model_dump(exclude_unset=True))
    if row is None:
        raise HTTPException(status_code=404, detail="Analytics record not found.")
    return row


@router.delete("/module5/api/analytics/records/{analyze_id}")
def remove_analytics_record(analyze_id: int, user: dict = admin_only):
    if not delete_analytics(analyze_id):
        raise HTTPException(status_code=404, detail="Analytics record not found.")
    return {"deleted": True, "analyze_id": analyze_id}


# ==========================================================
# COMPLETE CRUD API - NEUTRALIZED RECORDS
# ==========================================================

@router.post("/module5/api/neutralized", status_code=201)
def create_neutralized_record(data: NeutralizedCreate, user: dict = admin_only):
    return create_neutralized(data.model_dump())


@router.get("/module5/api/neutralized")
def list_neutralized_records(user: dict = staff_read):
    return list_neutralized()


@router.get("/module5/api/neutralized/{neutralizedid}")
def neutralized_record_detail(neutralizedid: int, user: dict = staff_read):
    row = get_neutralized(neutralizedid)
    if row is None:
        raise HTTPException(status_code=404, detail="Neutralized record not found.")
    return row


@router.put("/module5/api/neutralized/{neutralizedid}")
def edit_neutralized_record(
    neutralizedid: int,
    data: NeutralizedUpdate,
    user: dict = admin_only,
):
    row = update_neutralized(neutralizedid, data.model_dump(exclude_unset=True))
    if row is None:
        raise HTTPException(status_code=404, detail="Neutralized record not found.")
    return row


@router.delete("/module5/api/neutralized/{neutralizedid}")
def remove_neutralized_record(neutralizedid: int, user: dict = admin_only):
    if not delete_neutralized(neutralizedid):
        raise HTTPException(status_code=404, detail="Neutralized record not found.")
    return {"deleted": True, "neutralizedid": neutralizedid}


