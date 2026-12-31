from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    require_api_roles,
)
from backend.schemas.module1 import StaffCreateRequest, StaffUpdateRequest
from backend.services.module1_service import (
    create_staff_admin,
    delete_staff_record,
    get_staff_by_id,
    list_staff,
    update_staff_record,
)

router = APIRouter(tags=["Staff Management"])


@router.get("/staff")
def get_staff(
    search: Optional[str] = Query(default=None),
    role: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    return list_staff(search=search, role=role)


@router.get("/staff/{staff_id}")
def get_staff_member(
    staff_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    if user["role"] == ROLE_INVESTIGATOR and user["user_id"] != staff_id:
        raise HTTPException(
            status_code=403,
            detail="Investigators may only view their own staff details."
        )
    return get_staff_by_id(staff_id)


@router.post("/staff", status_code=201)
def create_staff(
    payload: StaffCreateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return create_staff_admin(payload.model_dump())


@router.put("/staff/{staff_id}")
def update_staff(
    staff_id: int,
    payload: StaffUpdateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return update_staff_record(
        staff_id,
        payload.model_dump(exclude_unset=True),
        acting_user=user,
    )


@router.delete("/staff/{staff_id}")
def delete_staff(
    staff_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return delete_staff_record(staff_id, acting_user=user)
