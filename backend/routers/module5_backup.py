from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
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
)

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter(tags=["Module 5 - Fraud Analytics & Alerts"])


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
                "message": "Module 5 (Fraud Analytics & Alert Management) is restricted to Investigators and Administrators.",
                "dashboard_url": get_dashboard_for_role(user["role"]),
                "active_page": "",
            },
            status_code=403,
        )
    return user, None


# ==========================================================
# PAGE ROUTES (ADMIN & INVESTIGATOR ONLY)
# ==========================================================

@router.get("/module5/analytics", response_class=HTMLResponse)
def module5_analytics_page(request: Request):
    user, resp = _require_staff_page(request)
    if resp:
        return resp

    payload = get_analytics_payload()
    return templates.TemplateResponse(
        request=request,
        name="module5/analytics.html",
        context={
            "title": "Fraud Analytics (Module 5) | FraudShieldMY",
            "user": user,
            "active_page": "m5_analytics",
            **payload,
        },
    )


@router.get("/module5/fraud-analysis", response_class=HTMLResponse)
def module5_fraud_analysis_page(request: Request):
    user, resp = _require_staff_page(request)
    if resp:
        return resp

    payload = get_fraud_analysis_payload()
    return templates.TemplateResponse(
        request=request,
        name="module5/fraud_analysis.html",
        context={
            "title": "Fraud Analysis (Module 5) | FraudShieldMY",
            "user": user,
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

    payload = get_notifications_payload(
        search=search,
        notif_type=notif_type,
        status=status,
    )
    return templates.TemplateResponse(
        request=request,
        name="module5/notifications.html",
        context={
            "title": "Alert Management (Module 5) | FraudShieldMY",
            "user": user,
            "active_page": "m5_alerts",
            **payload,
        },
    )


@router.post("/module5/notifications/{alert_id}/read")
def module5_mark_alert_read(
    alert_id: int,
    request: Request,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    mark_alert_read(alert_id)
    return RedirectResponse(url="/module5/notifications", status_code=303)


# ==========================================================
# PROTECTED API ROUTES (ADMIN & INVESTIGATOR ONLY)
# ==========================================================

@router.get("/module5/api/analytics")
def api_module5_analytics(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    return get_analytics_payload()


@router.get("/module5/api/fraud-analysis")
def api_module5_fraud_analysis(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    return get_fraud_analysis_payload()


@router.get("/module5/api/notifications")
def api_module5_notifications(
    search: str = "",
    notif_type: str = "",
    status: str = "",
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return get_notifications_payload(search=search, notif_type=notif_type, status=status)


@router.post("/module5/api/notifications/{alert_id}/read")
def api_module5_mark_alert_read(
    alert_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    result = mark_alert_read(alert_id)
    if not result["updated"]:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return result
