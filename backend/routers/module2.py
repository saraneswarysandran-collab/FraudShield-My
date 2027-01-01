from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    ROLE_USER,
    build_login_redirect,
    get_dashboard_for_role,
    get_session_user,
    require_api_auth,
    require_api_roles,
)
from backend.schemas.module2 import (
    ALLOWED_REPORT_STATUSES,
    FraudReportCreateRequest,
    FraudReportStatusRequest,
    FraudReportUpdateRequest,
    FraudTypeCreateRequest,
    FraudTypeUpdateRequest,
)
from backend.services.module2_adapter import (
    create_fraud_report_record,
    create_fraud_type_record,
    delete_fraud_report_record,
    delete_fraud_type_record,
    get_fraud_report_record,
    list_fraud_reports,
    list_fraud_types,
    update_fraud_report_record,
    update_fraud_type_record,
)
from backend.services.notification_events import (
    notify_fraud_report_created,
    notify_fraud_report_status_changed,
)

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter(tags=["Module 2 - Fraud Incident Reporting"])


def _require_page(request: Request, *allowed_roles: str, login_path: str = "/login"):
    user = get_session_user(request)
    if not user:
        return None, RedirectResponse(
            url=build_login_redirect(request, login_path),
            status_code=303,
        )
    if allowed_roles and user["role"] not in allowed_roles:
        return None, templates.TemplateResponse(
            request=request,
            name="errors/403.html",
            context={
                "title": "Access Denied | FraudShieldMY",
                "user": user,
                "message": "This Module 2 page is restricted to Investigators and Administrators.",
                "dashboard_url": get_dashboard_for_role(user["role"]),
                "active_page": "",
            },
            status_code=403,
        )
    return user, None


# ==========================================================
# PAGE ROUTES
# ==========================================================

@router.get("/module2/reports", response_class=HTMLResponse)
def module2_reports_page(request: Request):
    user, resp = _require_page(request)
    if resp:
        return resp

    try:
        types_payload = list_fraud_types()
        data_source = types_payload["data_source"]
        mode_note = types_payload["mode_note"]
    except HTTPException as exc:
        data_source = "unavailable"
        mode_note = exc.detail
    return templates.TemplateResponse(
        request=request,
        name="module2/reports.html",
        context={
            "title": "Fraud Incident Reporting (Module 2) | FraudShieldMY",
            "user": user,
            "active_page": "m2_reports",
            "can_manage": user["role"] in (ROLE_ADMIN, ROLE_INVESTIGATOR),
            "is_admin": user["role"] == ROLE_ADMIN,
            "report_statuses": ALLOWED_REPORT_STATUSES,
            "data_source": data_source,
            "mode_note": mode_note,
        },
    )


@router.get("/module2/categories", response_class=HTMLResponse)
def module2_categories_page(request: Request):
    user, resp = _require_page(
        request,
        ROLE_ADMIN,
        ROLE_INVESTIGATOR,
        login_path="/investigator/login",
    )
    if resp:
        return resp

    try:
        types_payload = list_fraud_types()
        data_source = types_payload["data_source"]
        mode_note = types_payload["mode_note"]
    except HTTPException as exc:
        data_source = "unavailable"
        mode_note = exc.detail
    return templates.TemplateResponse(
        request=request,
        name="module2/categories.html",
        context={
            "title": "Fraud Categories (Module 2) | FraudShieldMY",
            "user": user,
            "active_page": "m2_categories",
            "is_admin": user["role"] == ROLE_ADMIN,
            "data_source": data_source,
            "mode_note": mode_note,
        },
    )


# ==========================================================
# FRAUD CATEGORY APIs (/module2/api/types)
# ==========================================================

@router.get("/module2/api/types")
def api_list_types(
    search: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_auth),
):
    return list_fraud_types(search=search)


@router.post("/module2/api/types", status_code=201)
def api_create_type(
    payload: FraudTypeCreateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return create_fraud_type_record(payload.model_dump())


@router.put("/module2/api/types/{fraud_type_id}")
def api_update_type(
    fraud_type_id: int,
    payload: FraudTypeUpdateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return update_fraud_type_record(
        fraud_type_id,
        payload.model_dump(exclude_unset=True),
    )


@router.delete("/module2/api/types/{fraud_type_id}")
def api_delete_type(
    fraud_type_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return delete_fraud_type_record(fraud_type_id)


# ==========================================================
# FRAUD REPORT APIs (/module2/api/reports)
# ==========================================================

@router.get("/module2/api/reports")
def api_list_reports(
    search: Optional[str] = Query(default=None),
    fraud_type_id: Optional[int] = Query(default=None, ge=1),
    status: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_auth),
):
    owner_filter = user["user_id"] if user["role"] == ROLE_USER else None
    return list_fraud_reports(
        search=search,
        fraud_type_id=fraud_type_id,
        status=status,
        owner_user_id=owner_filter,
    )


@router.get("/module2/api/reports/{report_id}")
def api_get_report(
    report_id: int,
    user: dict = Depends(require_api_auth),
):
    result = get_fraud_report_record(report_id)
    if user["role"] == ROLE_USER and result["report"]["user_id"] != user["user_id"]:
        raise HTTPException(
            status_code=403,
            detail="You may only view your own fraud reports.",
        )
    return result


@router.post("/module2/api/reports", status_code=201)
def api_create_report(
    payload: FraudReportCreateRequest,
    user: dict = Depends(require_api_auth),
):
    data = payload.model_dump()
    if user["role"] == ROLE_USER:
        # Prevent spoofing another user_id or report_status
        data["user_id"] = user["user_id"]
        data["staff_id"] = None
        data["report_status"] = "Pending"
    else:
        if data.get("user_id") is None:
            data["user_id"] = user["user_id"]
        if data.get("staff_id") is None:
            data["staff_id"] = user["user_id"]
    result = create_fraud_report_record(data)
    rep = result.get("report") or {}
    if rep.get("report_id"):
        notify_fraud_report_created(
            report_id=int(rep["report_id"]),
            owner_user_id=rep.get("user_id"),
            loss_amount=rep.get("loss_amount", 0),
            data_source=result.get("data_source", "live"),
        )
    return result


@router.put("/module2/api/reports/{report_id}")
def api_update_report(
    report_id: int,
    payload: FraudReportUpdateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    updates = payload.model_dump(exclude_unset=True)
    result = update_fraud_report_record(report_id, updates)
    rep = result.get("report") or {}
    if updates.get("report_status") and rep.get("report_status"):
        notify_fraud_report_status_changed(
            report_id=report_id,
            owner_user_id=rep.get("user_id"),
            new_status=rep["report_status"],
            assigned_staff_id=rep.get("staff_id"),
            data_source=result.get("data_source", "live"),
        )
    return result


@router.patch("/module2/api/reports/{report_id}/status")
def api_update_report_status(
    report_id: int,
    payload: FraudReportStatusRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    result = update_fraud_report_record(
        report_id,
        {"report_status": payload.report_status, "staff_id": user["user_id"]},
    )
    rep = result.get("report") or {}
    notify_fraud_report_status_changed(
        report_id=report_id,
        owner_user_id=rep.get("user_id"),
        new_status=payload.report_status,
        assigned_staff_id=rep.get("staff_id"),
        data_source=result.get("data_source", "live"),
    )
    return result


@router.delete("/module2/api/reports/{report_id}")
def api_delete_report(
    report_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return delete_fraud_report_record(report_id)
