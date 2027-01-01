from datetime import date
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import ValidationError

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    require_api_auth,
    require_api_roles,
)
from backend.schemas.module4 import (
    EvidenceCreateRequest,
    EvidenceTypeCreateRequest,
    EvidenceTypeUpdateRequest,
    EvidenceUpdateRequest,
)
from backend.services.file_storage import (
    get_media_type,
    resolve_safe_file_path,
    save_evidence_file,
)
from backend.services.module1_service import get_dashboard_stats
from backend.services.module4_service import (
    create_evidence_record,
    create_evidence_type_record,
    delete_evidence_record,
    delete_evidence_type_record,
    get_evidence_by_id,
    get_evidence_type_by_id,
    list_evidence,
    list_evidence_types,
    update_evidence_record,
    update_evidence_type_record,
)
from backend.services.mysql_report_check import validate_report_id
from backend.services.notification_events import notify_evidence_event

router = APIRouter(tags=["Evidence Management"])


# ==========================================================
# SHARED METADATA / REPORT CHECK HELPERS
# ==========================================================

@router.get("/api/dashboard/stats", tags=["Dashboard"])
def dashboard_stats(user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR))):
    return get_dashboard_stats()


@router.get("/api/reports/check/{report_id}", tags=["Cross-Database Integration"])
def check_report_id(
    report_id: int,
    user: dict = Depends(require_api_auth),
):
    if report_id < 1:
        raise HTTPException(status_code=400, detail="Report ID must be a positive integer.")
    return validate_report_id(report_id)


# ==========================================================
# EVIDENCE TYPE CRUD
# ==========================================================

@router.get("/evidence-types")
def get_evidence_types(
    search: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return list_evidence_types(search=search)


@router.get("/evidence-types/{evidence_type_id}")
def get_evidence_type(
    evidence_type_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return get_evidence_type_by_id(evidence_type_id)


@router.post("/evidence-types", status_code=201)
def create_evidence_type(
    payload: EvidenceTypeCreateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return create_evidence_type_record(payload.model_dump())


@router.put("/evidence-types/{evidence_type_id}")
def update_evidence_type(
    evidence_type_id: int,
    payload: EvidenceTypeUpdateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return update_evidence_type_record(
        evidence_type_id,
        payload.model_dump(exclude_unset=True),
    )


@router.delete("/evidence-types/{evidence_type_id}")
def delete_evidence_type(
    evidence_type_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return delete_evidence_type_record(evidence_type_id)


# ==========================================================
# EVIDENCE CRUD
# ==========================================================

@router.get("/evidence")
def get_evidence(
    search: Optional[str] = Query(default=None),
    evidence_type_id: Optional[int] = Query(default=None),
    report_id: Optional[int] = Query(default=None),
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return list_evidence(
        search=search,
        evidence_type_id=evidence_type_id,
        report_id=report_id,
    )


@router.get("/evidence/{evidence_id}")
def get_evidence_item(
    evidence_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return get_evidence_by_id(evidence_id)


@router.post("/evidence", status_code=201)
def create_evidence(
    payload: EvidenceCreateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    result = create_evidence_record(payload.model_dump(), stored_file_key=None)
    rec = result.get("record") or {}
    if rec.get("evidence_id"):
        notify_evidence_event(
            evidence_id=int(rec["evidence_id"]),
            report_id=rec.get("report_id"),
            action="uploaded",
        )
    return result


@router.post("/api/evidence/upload", status_code=201)
async def create_evidence_with_upload(
    evidence_type_id: int = Form(...),
    report_id: int = Form(...),
    evidence_name: str = Form(...),
    evidence_description: Optional[str] = Form(default=None),
    evidence_date: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    parsed_date: Optional[date] = None
    if evidence_date and evidence_date.strip():
        try:
            parsed_date = date.fromisoformat(evidence_date.strip())
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Evidence date must be in YYYY-MM-DD format."
            )

    try:
        validated = EvidenceCreateRequest(
            evidence_type_id=evidence_type_id,
            report_id=report_id,
            evidence_name=evidence_name,
            evidence_description=evidence_description,
            evidence_date=parsed_date,
        )
    except ValidationError as exc:
        msgs = [e.get("msg", "Invalid input.").replace("Value error, ", "", 1) for e in exc.errors()]
        raise HTTPException(status_code=400, detail=" ".join(msgs))

    stored_key = None
    if file and file.filename:
        stored_key = await save_evidence_file(file)

    result = create_evidence_record(validated.model_dump(), stored_file_key=stored_key)
    rec = result.get("record") or {}
    if rec.get("evidence_id"):
        notify_evidence_event(
            evidence_id=int(rec["evidence_id"]),
            report_id=rec.get("report_id"),
            action="uploaded",
        )
    return result


@router.post("/api/evidence/{evidence_id}/file")
async def upload_evidence_attachment(
    evidence_id: int,
    file: UploadFile = File(...),
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    stored_key = await save_evidence_file(file)
    result = update_evidence_record(evidence_id, {}, new_file_key=stored_key)
    rec = result.get("record") or {}
    notify_evidence_event(
        evidence_id=evidence_id,
        report_id=rec.get("report_id"),
        action="updated",
    )
    return result


@router.get("/api/evidence/{evidence_id}/download")
def download_evidence_file(
    evidence_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    record = get_evidence_by_id(evidence_id)
    file_path = resolve_safe_file_path(record.get("evidence_file_path"))
    safe_download_name = f"evidence_{evidence_id}{file_path.suffix}"
    return FileResponse(
        path=str(file_path),
        media_type=get_media_type(file_path.name),
        filename=safe_download_name,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.put("/evidence/{evidence_id}")
def update_evidence(
    evidence_id: int,
    payload: EvidenceUpdateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    result = update_evidence_record(
        evidence_id,
        payload.model_dump(exclude_unset=True),
    )
    rec = result.get("record") or {}
    notify_evidence_event(
        evidence_id=evidence_id,
        report_id=rec.get("report_id"),
        action="updated",
    )
    return result


@router.delete("/evidence/{evidence_id}")
def delete_evidence(
    evidence_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    report_id = None
    try:
        existing = get_evidence_by_id(evidence_id)
        report_id = existing.get("report_id")
    except HTTPException:
        pass
    result = delete_evidence_record(evidence_id)
    notify_evidence_event(
        evidence_id=evidence_id,
        report_id=report_id,
        action="removed",
    )
    return result
