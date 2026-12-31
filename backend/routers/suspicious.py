from typing import Optional

from fastapi import APIRouter, Depends, Query

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    ROLE_USER,
    require_api_auth,
    require_api_roles,
)
from backend.schemas.module1 import SuspiciousCreateRequest, SuspiciousUpdateRequest
from backend.services.module1_service import (
    create_suspicious_record,
    delete_suspicious_record,
    get_suspicious_by_id,
    list_suspicious,
    update_suspicious_record,
)

router = APIRouter(tags=["Suspicious Entity Management"])


@router.get("/suspicious")
def get_suspicious(
    search: Optional[str] = Query(default=None),
    suspicious_type: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    verification_status: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_auth),
):
    # Public users can only search verified suspicious entities
    verified_only = user["role"] == ROLE_USER
    return list_suspicious(
        search=search,
        suspicious_type=suspicious_type,
        risk_level=risk_level,
        verification_status=verification_status,
        verified_only=verified_only,
    )


@router.get("/suspicious/{suspicious_id}")
def get_suspicious_entity(
    suspicious_id: int,
    user: dict = Depends(require_api_auth),
):
    return get_suspicious_by_id(
        suspicious_id,
        verified_only=(user["role"] == ROLE_USER),
    )


@router.post("/suspicious", status_code=201)
def create_suspicious(
    payload: SuspiciousCreateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return create_suspicious_record(payload.model_dump(), acting_user=user)


@router.put("/suspicious/{suspicious_id}")
def update_suspicious(
    suspicious_id: int,
    payload: SuspiciousUpdateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return update_suspicious_record(
        suspicious_id,
        payload.model_dump(exclude_unset=True, exclude_none=True),
    )


@router.delete("/suspicious/{suspicious_id}")
def delete_suspicious(
    suspicious_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return delete_suspicious_record(suspicious_id)
