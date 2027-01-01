from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    ROLE_USER,
    build_login_redirect,
    get_dashboard_for_role,
    get_session_user,
)
from backend.schemas.module1 import (
    ALLOWED_CURRENT_STATUSES,
    ALLOWED_REQUEST_STATUSES,
    ALLOWED_RISK_LEVELS,
    ALLOWED_STAFF_ROLES,
    ALLOWED_SUSPICIOUS_TYPES,
    ALLOWED_USER_STATUSES,
    ALLOWED_VERIFICATION_STATUSES,
)
from backend.services.module2_adapter import get_data_mode as get_m2_mode
from backend.services.module3_adapter import get_data_mode as get_m3_mode
from backend.services.module5_adapter import get_data_mode as get_m5_mode

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter()


def _get_module_modes() -> dict[str, str]:
    """Return actual configured data modes for integrated modules."""
    return {
        "m1": "live",
        "m2": get_m2_mode(),
        "m3": get_m3_mode(),
        "m4": "live",
        "m5": get_m5_mode(),
    }


def _forbidden(request: Request, user: dict, message: str = "You do not have permission to access this page."):
    return templates.TemplateResponse(
        request=request,
        name="errors/403.html",
        context={
            "title": "Access Denied | FraudShieldMY",
            "user": user,
            "message": message,
            "dashboard_url": get_dashboard_for_role(user["role"]),
            "active_page": "",
        },
        status_code=403,
    )


def _require_page(request: Request, *allowed_roles: str, login_path: str = "/login"):
    user = get_session_user(request)
    if not user:
        return None, RedirectResponse(
            url=build_login_redirect(request, login_path),
            status_code=303,
        )
    if allowed_roles and user["role"] not in allowed_roles:
        return None, _forbidden(request, user)
    return user, None


# ==========================================================
# PUBLIC LANDING & DASHBOARD REDIRECT
# ==========================================================

@router.get("/", response_class=HTMLResponse)
def landing_page(request: Request):
    user = get_session_user(request)
    return templates.TemplateResponse(
        request=request,
        name="landing.html",
        context={
            "title": "FraudShieldMY | Online Scam Reporting & Verification Platform",
            "user": user,
            "dashboard_url": get_dashboard_for_role(user["role"]) if user else None,
        },
    )


@router.get("/dashboard")
def dashboard_redirect(request: Request):
    user = get_session_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)


# ==========================================================
# ROLE DASHBOARDS
# ==========================================================

@router.get("/user/dashboard", response_class=HTMLResponse)
def user_dashboard(request: Request):
    user, resp = _require_page(request, ROLE_USER, login_path="/login")
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="dashboards/user_dashboard.html",
        context={
            "title": "User Dashboard | FraudShieldMY",
            "user": user,
            "active_page": "dashboard",
        },
    )


@router.get("/investigator/dashboard", response_class=HTMLResponse)
def investigator_dashboard(request: Request):
    user, resp = _require_page(request, ROLE_INVESTIGATOR, login_path="/investigator/login")
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="dashboards/investigator_dashboard.html",
        context={
            "title": "Investigator Dashboard | FraudShieldMY",
            "user": user,
            "active_page": "dashboard",
            "module_modes": _get_module_modes(),
        },
    )


@router.get("/admin/dashboard", response_class=HTMLResponse)
def admin_dashboard(request: Request):
    user, resp = _require_page(request, ROLE_ADMIN, login_path="/admin/login")
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "title": "Admin Dashboard | FraudShieldMY",
            "user": user,
            "active_page": "dashboard",
            "module_modes": _get_module_modes(),
        },
    )


# ==========================================================
# PROFILE PAGE
# ==========================================================

@router.get("/profile", response_class=HTMLResponse)
def profile_page(request: Request):
    user, resp = _require_page(request)
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="users/profile.html",
        context={
            "title": "My Profile | FraudShieldMY",
            "user": user,
            "active_page": "profile",
        },
    )


# ==========================================================
# MODULE 1 MANAGEMENT PAGES
# ==========================================================

@router.get("/manage/users", response_class=HTMLResponse)
def manage_users_page(request: Request):
    user, resp = _require_page(request, ROLE_ADMIN, login_path="/admin/login")
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="users/users.html",
        context={
            "title": "User Management | FraudShieldMY",
            "user": user,
            "active_page": "users",
            "user_statuses": ALLOWED_USER_STATUSES,
        },
    )


@router.get("/manage/staff", response_class=HTMLResponse)
def manage_staff_page(request: Request):
    user, resp = _require_page(request, ROLE_ADMIN, login_path="/admin/login")
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="users/staff.html",
        context={
            "title": "Staff Management | FraudShieldMY",
            "user": user,
            "active_page": "staff",
            "staff_roles": ALLOWED_STAFF_ROLES,
        },
    )


@router.get("/manage/suspicious", response_class=HTMLResponse)
def manage_suspicious_page(request: Request):
    user, resp = _require_page(request)
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="verification/suspicious.html",
        context={
            "title": "Suspicious Entities | FraudShieldMY",
            "user": user,
            "active_page": "suspicious",
            "can_manage": user["role"] in (ROLE_ADMIN, ROLE_INVESTIGATOR),
            "suspicious_types": ALLOWED_SUSPICIOUS_TYPES,
            "risk_levels": ALLOWED_RISK_LEVELS,
            "verification_statuses": ALLOWED_VERIFICATION_STATUSES,
            "current_statuses": ALLOWED_CURRENT_STATUSES,
        },
    )


@router.get("/manage/verifications", response_class=HTMLResponse)
def manage_verifications_page(request: Request):
    user, resp = _require_page(request)
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="verification/requests.html",
        context={
            "title": "Verification Requests | FraudShieldMY",
            "user": user,
            "active_page": "verifications",
            "can_manage": user["role"] in (ROLE_ADMIN, ROLE_INVESTIGATOR),
            "is_admin": user["role"] == ROLE_ADMIN,
            "request_statuses": ALLOWED_REQUEST_STATUSES,
        },
    )


# ==========================================================
# MODULE 4 MANAGEMENT PAGES
# ==========================================================

@router.get("/manage/evidence-types", response_class=HTMLResponse)
def manage_evidence_types_page(request: Request):
    user, resp = _require_page(
        request,
        ROLE_ADMIN,
        ROLE_INVESTIGATOR,
        login_path="/investigator/login",
    )
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="evidence/evidence_types.html",
        context={
            "title": "Evidence Types | FraudShieldMY",
            "user": user,
            "active_page": "evidence_types",
            "is_admin": user["role"] == ROLE_ADMIN,
        },
    )


@router.get("/manage/evidence", response_class=HTMLResponse)
def manage_evidence_page(request: Request):
    user, resp = _require_page(
        request,
        ROLE_ADMIN,
        ROLE_INVESTIGATOR,
        login_path="/investigator/login",
    )
    if resp:
        return resp
    return templates.TemplateResponse(
        request=request,
        name="evidence/evidence.html",
        context={
            "title": "Evidence Management | FraudShieldMY",
            "user": user,
            "active_page": "evidence",
        },
    )
