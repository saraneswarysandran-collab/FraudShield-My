from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from backend.schemas.module3 import (
    FraudCaseCreate,
    FraudCaseUpdate,
    InvestigationProgressCreate,
    InvestigationProgressUpdate,
    InvestigatorCreate,
    InvestigatorUpdate,
)

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    build_login_redirect,
    get_dashboard_for_role,
    get_session_user,
    require_api_roles,
)

from backend.services.module3_adapter import (
    ALLOWED_CASE_STATUSES,
    create_case_payload,
    get_case_detail_payload,
    get_cases_payload,
    get_investigator_by_id_payload,
    get_investigators_payload,
    get_progress_by_id_payload,
    get_progress_payload,
    update_case_status_payload,
    update_case_payload,
    delete_case_payload,
    create_progress_payload,
    update_progress_payload,
    delete_progress_payload,
    create_investigator_payload,
    update_investigator_payload,
    delete_investigator_payload,
)
from backend.services.notification_events import (
    notify_case_created,
    notify_case_status_changed,
    notify_progress_updated,
)


def _lookup_case_refs(case_id: int | str) -> tuple[int | None, int | None]:
    """Best-effort read-only lookup of (ReportID, InvestigatorID) for recipient resolution."""
    try:
        detail = get_case_detail_payload(str(case_id)).get("case") or {}
        raw_rep = detail.get("REPORT_ID") or detail.get("ReportID")
        raw_inv = detail.get("INVESTIGATOR_ID") or detail.get("InvestigatorID")
        rep_id = int(raw_rep) if raw_rep is not None and str(raw_rep).isdigit() else None
        inv_id = int(raw_inv) if raw_inv is not None and str(raw_inv).isdigit() else None
        return rep_id, inv_id
    except Exception:
        return None, None



BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter(tags=["Module 3 - Case & Investigation"])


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
                "message": "Module 3 (Case & Investigation Management) is restricted to Investigators and Administrators.",
                "dashboard_url": get_dashboard_for_role(user["role"]),
                "active_page": "",
            },
            status_code=403,
        )
    return user, None


# ==========================================================
# PAGE ROUTES (ADMIN & INVESTIGATOR ONLY)
# ==========================================================

@router.get("/module3/cases", response_class=HTMLResponse)
def module3_cases_page(request: Request):
    user, resp = _require_staff_page(request)
    if resp:
        return resp

    try:
        payload = get_cases_payload()
        cases = payload["cases"]
        data_source = payload["data_source"]
        mode_note = payload["mode_note"]
    except Exception as exc:
        cases = []
        data_source = "unavailable"
        mode_note = getattr(exc, "detail", None) or "SQL Server database is currently unavailable."

    return templates.TemplateResponse(
        request=request,
        name="module3/cases.html",
        context={
            "title": "Fraud Cases (Module 3) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m3_cases",
            "cases": cases,
            "total_cases": len(cases),
            "open_cases": sum(1 for c in cases if c.get("STATUS") == "Open"),
            "investigating_cases": sum(1 for c in cases if c.get("STATUS") == "Under Investigation"),
            "closed_cases": sum(1 for c in cases if c.get("STATUS") == "Closed"),
            "data_source": data_source,
            "mode_note": mode_note,
        },
    )


@router.get("/module3/cases/new", response_class=HTMLResponse)
def module3_new_case_page(request: Request):
    user, resp = _require_staff_page(request)
    if resp:
        return resp

    try:
        inv_payload = get_investigators_payload()
        investigators = inv_payload["investigators"]
        data_source = inv_payload["data_source"]
        mode_note = inv_payload["mode_note"]
    except Exception as exc:
        investigators = []
        data_source = "unavailable"
        mode_note = getattr(exc, "detail", None) or "SQL Server database is currently unavailable."

    return templates.TemplateResponse(
        request=request,
        name="module3/new_case.html",
        context={
            "title": "Create New Case (Module 3) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m3_cases",
            "investigators": investigators,
            "data_source": data_source,
            "mode_note": mode_note,
        },
    )


@router.get("/module3/cases/{case_id}", response_class=HTMLResponse)
def module3_case_details_page(request: Request, case_id: str):
    user, resp = _require_staff_page(request)
    if resp:
        return resp

    try:
        payload = get_case_detail_payload(case_id)
    except Exception as exc:
        return templates.TemplateResponse(
            request=request,
            name="module3/case_details.html",
            context={
                "title": "Case Unavailable (Module 3) | FraudShieldMY",
                "user": user,
                "is_admin": user["role"] == ROLE_ADMIN,
                "active_page": "m3_cases",
                "case": None,
                "missing_case_id": case_id,
                "data_source": "unavailable",
                "mode_note": getattr(exc, "detail", None) or "SQL Server database is currently unavailable.",
            },
            status_code=503,
        )

    if payload["case"] is None:
        return templates.TemplateResponse(
            request=request,
            name="module3/case_details.html",
            context={
                "title": "Case Not Found (Module 3) | FraudShieldMY",
                "user": user,
                "is_admin": user["role"] == ROLE_ADMIN,
                "active_page": "m3_cases",
                "case": None,
                "missing_case_id": case_id,
                "data_source": payload["data_source"],
                "mode_note": payload["mode_note"],
            },
            status_code=404,
        )

    return templates.TemplateResponse(
        request=request,
        name="module3/case_details.html",
        context={
            "title": f"Case {case_id} (Module 3) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m3_cases",
            "case": payload["case"],
            "missing_case_id": None,
            "data_source": payload["data_source"],
            "mode_note": payload["mode_note"],
        },
    )


@router.get("/module3/investigation-progress", response_class=HTMLResponse)
def module3_progress_page(request: Request):
    user, resp = _require_staff_page(request)
    if resp:
        return resp

    try:
        payload = get_progress_payload()
        activities = payload["activities"]
        data_source = payload["data_source"]
        mode_note = payload["mode_note"]
    except Exception as exc:
        activities = []
        data_source = "unavailable"
        mode_note = getattr(exc, "detail", None) or "SQL Server database is currently unavailable."

    return templates.TemplateResponse(
        request=request,
        name="module3/investigation_progress.html",
        context={
            "title": "Investigation Progress (Module 3) | FraudShieldMY",
            "user": user,
            "is_admin": user["role"] == ROLE_ADMIN,
            "active_page": "m3_progress",
            "activities": activities,
            "total_activities": len(activities),
            "ongoing_activities": sum(1 for a in activities if a.get("STATUS") == "In Progress"),
            "completed_activities": sum(1 for a in activities if a.get("STATUS") == "Completed"),
            "pending_activities": sum(1 for a in activities if a.get("STATUS") == "Pending"),
            "data_source": data_source,
            "mode_note": mode_note,
        },
    )


# ==========================================================
# PROTECTED API ROUTES (ADMIN & INVESTIGATOR ONLY)
# ==========================================================

@router.get("/module3/api/cases")
def api_module3_cases(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    return get_cases_payload()


@router.get("/module3/api/cases/{case_id}")
def api_module3_case_detail(
    case_id: str,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    payload = get_case_detail_payload(case_id)
    if payload["case"] is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return payload


@router.post("/module3/api/cases", status_code=201)
def api_module3_create_case(
    data: FraudCaseCreate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    if data.caseStatus not in ALLOWED_CASE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid case status. Allowed values: {', '.join(ALLOWED_CASE_STATUSES)}.",
        )
    payload = data.model_dump()
    payload["StaffID"] = user["user_id"]
    try:
        result = create_case_payload(payload)
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))

    if result.get("CaseID"):
        notify_case_created(
            case_id=result["CaseID"],
            report_id=data.ReportID,
            sqlserver_investigator_id=data.InvestigatorID,
            data_source=result.get("data_source", "live"),
        )
    return result


@router.patch("/module3/api/cases/{case_id}/status")
def api_module3_update_case_status(
    case_id: str,
    data: dict[str, Any],
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    new_status = str(data.get("caseStatus") or data.get("status") or "").strip()
    try:
        result = update_case_status_payload(case_id, new_status)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    if not result["updated"]:
        raise HTTPException(status_code=404, detail="Case not found.")
    rep_id, inv_id = _lookup_case_refs(case_id)
    notify_case_status_changed(
        case_id=case_id,
        report_id=rep_id,
        sqlserver_investigator_id=inv_id,
        new_status=new_status,
        data_source=result.get("data_source", "live"),
    )
    return result


@router.get("/module3/api/investigators")
def api_module3_investigators(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    return get_investigators_payload()


@router.get("/module3/api/investigators/{investigator_id}")
def api_module3_investigator_detail(
    investigator_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    row = get_investigator_by_id_payload(investigator_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Investigator not found.")
    return row

# ==========================================================
# INVESTIGATOR CRUD
# ==========================================================

@router.post("/module3/api/investigators", status_code=201)
def api_module3_create_investigator(
    data: InvestigatorCreate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    try:
        return create_investigator_payload(data.model_dump())
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.put("/module3/api/investigators/{investigator_id}")
def api_module3_update_investigator(
    investigator_id: int,
    data: InvestigatorUpdate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    try:
        result = update_investigator_payload(
            investigator_id,
            data.model_dump(),
        )
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))

    if not result["updated"]:
        raise HTTPException(status_code=404, detail="Investigator not found.")

    return result


@router.delete("/module3/api/investigators/{investigator_id}")
def api_module3_delete_investigator(
    investigator_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    try:
        result = delete_investigator_payload(investigator_id)
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))

    if not result["deleted"]:
        raise HTTPException(status_code=404, detail="Investigator not found.")

    return result


@router.get("/module3/api/investigation-progress")
def api_module3_progress(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    return get_progress_payload()


@router.get("/module3/api/investigation-progress/{progress_id}")
def api_module3_progress_detail(
    progress_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    row = get_progress_by_id_payload(progress_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Investigation progress not found.")
    return row

# ==========================================================
# INVESTIGATION PROGRESS CRUD
# ==========================================================

@router.post("/module3/api/investigation-progress", status_code=201)
def api_module3_create_progress(
    data: InvestigationProgressCreate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    try:
        result = create_progress_payload(data.model_dump())
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))

    if result.get("ProgressID"):
        rep_id, inv_id = _lookup_case_refs(data.CaseID)
        notify_progress_updated(
            progress_id=result["ProgressID"],
            case_id=data.CaseID,
            report_id=rep_id,
            sqlserver_investigator_id=inv_id,
            progress_status=data.progressStatus,
            data_source=result.get("data_source", "live"),
        )
    return result


@router.put("/module3/api/investigation-progress/{progress_id}")
def api_module3_update_progress(
    progress_id: int,
    data: InvestigationProgressUpdate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    try:
        result = update_progress_payload(progress_id, data.model_dump())
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))

    if not result["updated"]:
        raise HTTPException(status_code=404, detail="Investigation progress not found.")

    rep_id, inv_id = _lookup_case_refs(data.CaseID)
    notify_progress_updated(
        progress_id=progress_id,
        case_id=data.CaseID,
        report_id=rep_id,
        sqlserver_investigator_id=inv_id,
        progress_status=data.progressStatus,
        data_source=result.get("data_source", "live"),
    )
    return result


@router.delete("/module3/api/investigation-progress/{progress_id}")
def api_module3_delete_progress(
    progress_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    try:
        result = delete_progress_payload(progress_id)
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err))

    if not result["deleted"]:
        raise HTTPException(status_code=404, detail="Investigation progress not found.")

    return result


# ==========================================================
# FULL CASE CRUD - UPDATE AND DELETE
# ==========================================================

@router.put("/module3/api/cases/{case_id}")
def api_module3_update_case(
    case_id: int,
    data: FraudCaseUpdate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    payload = data.model_dump()
    payload["StaffID"] = user["user_id"]

    try:
        result = update_case_payload(case_id, payload)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    except RuntimeError as err:
        raise HTTPException(status_code=400, detail=str(err))

    if not result["updated"]:
        raise HTTPException(status_code=404, detail="Case not found.")

    notify_case_status_changed(
        case_id=case_id,
        report_id=data.ReportID,
        sqlserver_investigator_id=data.InvestigatorID,
        new_status=data.caseStatus,
        data_source=result.get("data_source", "live"),
    )
    return result


@router.delete("/module3/api/cases/{case_id}")
def api_module3_delete_case(
    case_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    try:
        result = delete_case_payload(case_id)
    except RuntimeError as err:
        raise HTTPException(status_code=400, detail=str(err))

    if not result["deleted"]:
        raise HTTPException(status_code=404, detail="Case not found.")

    return result

