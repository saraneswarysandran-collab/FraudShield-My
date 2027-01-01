from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    ROLE_USER,
    require_api_auth,
    require_api_roles,
)
from backend.schemas.module1 import (
    VerificationRequestCreate,
    VerificationRequestUpdate,
)
from backend.services.module1_service import (
    create_verification_request_record,
    delete_verification_request_record,
    get_verification_request_by_id,
    list_verification_requests,
    update_verification_request_record,
)
from backend.services.notification_events import (
    notify_verification_request_created,
    notify_verification_request_updated,
)

router = APIRouter(tags=["Verification Requests"])


@router.get("/verification-requests/mine")
def get_my_verification_requests(
    request: Request,
    search: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_auth),
):
    if user["role"] in (ROLE_ADMIN, ROLE_INVESTIGATOR):
        return list_verification_requests(search=search, status=status)

    submitted_ids = [
        int(rid) for rid in request.session.get("submitted_request_ids", [])
        if str(rid).isdigit()
    ]
    result = list_verification_requests(
        search=search,
        status=status,
        only_request_ids=submitted_ids,
    )
    result["scope_note"] = (
        "Showing verification requests submitted in your current session. "
        "The existing Oracle VERIFICATION_REQUEST table does not contain a USER_ID column."
    )
    return result


@router.get("/verification-requests")
def get_verification_requests(
    search: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    unlinked_only: bool = Query(default=False),
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return list_verification_requests(
        search=search,
        status=status,
        unlinked_only=unlinked_only,
    )


@router.get("/verification-requests/{request_id}")
def get_verification_request(
    request_id: int,
    request: Request,
    user: dict = Depends(require_api_auth),
):
    if user["role"] == ROLE_USER:
        allowed_ids = {
            int(rid) for rid in request.session.get("submitted_request_ids", [])
            if str(rid).isdigit()
        }
        if request_id not in allowed_ids:
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to view this verification request."
            )
    return get_verification_request_by_id(request_id)


@router.post("/verification-requests", status_code=201)
def create_verification_request(
    request: Request,
    payload: VerificationRequestCreate,
    user: dict = Depends(require_api_auth),
):
    result = create_verification_request_record(payload.model_dump(), acting_user=user)
    rec = result.get("record") or {}
    if user["role"] == ROLE_USER:
        ids = list(request.session.get("submitted_request_ids", []))
        new_id = rec["request_id"]
        if new_id not in ids:
            ids.append(new_id)
        request.session["submitted_request_ids"] = ids[-50:]
    if rec.get("request_id"):
        notify_verification_request_created(
            request_id=int(rec["request_id"]),
            report_id=rec.get("report_id"),
            assigned_staff_id=rec.get("staff_id"),
            acting_user=user,
        )
    return result


@router.put("/verification-requests/{request_id}")
def update_verification_request(
    request_id: int,
    payload: VerificationRequestUpdate,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    result = update_verification_request_record(
        request_id,
        payload.model_dump(exclude_unset=True),
    )
    rec = result.get("record") or {}
    notify_verification_request_updated(
        request_id=request_id,
        report_id=rec.get("report_id"),
        new_status=rec.get("request_status"),
        staff_id=rec.get("staff_id"),
    )
    return result


@router.delete("/verification-requests/{request_id}")
def delete_verification_request(
    request_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return delete_verification_request_record(request_id)
