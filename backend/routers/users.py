from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_USER,
    require_api_auth,
    require_api_roles,
)
from backend.schemas.module1 import (
    UserCreateRequest,
    UserStatusRequest,
    UserUpdateRequest,
)
from backend.services.module1_service import (
    create_user_admin,
    delete_user_record,
    get_user_by_id,
    list_users,
    update_user_record,
    update_user_status,
)

router = APIRouter(tags=["User Management"])


@router.get("/users")
def get_users(
    search: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return list_users(search=search, status=status)


@router.get("/users/{user_id}")
def get_user(
    user_id: int,
    user: dict = Depends(require_api_auth),
):
    if user["role"] == ROLE_USER and user["user_id"] != user_id:
        raise HTTPException(status_code=403, detail="You may only view your own account.")
    if user["role"] not in (ROLE_ADMIN, ROLE_USER):
        raise HTTPException(status_code=403, detail="You do not have permission to view this user record.")
    return get_user_by_id(user_id)


@router.post("/users", status_code=201)
def create_user(
    payload: UserCreateRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return create_user_admin(payload.model_dump())


@router.put("/users/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    user: dict = Depends(require_api_auth),
):
    updates = payload.model_dump(exclude_unset=True)
    if user["role"] == ROLE_USER:
        if user["user_id"] != user_id:
            raise HTTPException(status_code=403, detail="You may only edit your own account.")
        # Users cannot change their own account status
        updates.pop("account_status", None)
    elif user["role"] != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only administrators can modify user accounts.")
    return update_user_record(user_id, updates)


@router.patch("/users/{user_id}/status")
def patch_user_status(
    user_id: int,
    payload: UserStatusRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return update_user_status(user_id, payload.account_status)


@router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    user: dict = Depends(require_api_roles(ROLE_ADMIN)),
):
    return delete_user_record(user_id)
