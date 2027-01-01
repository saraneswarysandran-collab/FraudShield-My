"""
Unified Three-Role Notification Router for FraudShieldMY (Stage 6B).

All routes require authentication and enforce strict backend RBAC and
recipient ownership via `backend.services.notification_service`.
Foreign or nonexistent notification IDs both return a generic HTTP 404
to prevent cross-user or cross-investigator information leakage.
"""

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from backend.auth.dependencies import (
    build_login_redirect,
    get_session_user,
    require_api_auth,
)
from backend.services.notification_service import (
    list_for_user,
    mark_all_read_for_user,
    mark_read_for_user,
    mark_unread_for_user,
    unread_count_for_user,
)

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter(tags=["Notifications (Unified)"])


@router.get("/notifications", response_class=HTMLResponse)
def notifications_center_page(request: Request):
    user = get_session_user(request)
    if not user:
        return RedirectResponse(
            url=build_login_redirect(request, "/login"),
            status_code=303,
        )
    return templates.TemplateResponse(
        request=request,
        name="notifications/center.html",
        context={
            "title": "Notifications | FraudShieldMY",
            "user": user,
            "active_page": "notifications",
        },
    )


@router.get("/api/notifications")
def api_list_notifications(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    category: Optional[str] = Query(default=None, max_length=50),
    priority: Optional[str] = Query(default=None, max_length=15),
    is_read: Optional[bool] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=100),
    user: dict = Depends(require_api_auth),
):
    try:
        return list_for_user(
            user,
            page=page,
            page_size=page_size,
            category=category,
            priority=priority,
            is_read=is_read,
            search=search,
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/api/notifications/unread-count")
def api_unread_notification_count(user: dict = Depends(require_api_auth)):
    return {"unread_count": unread_count_for_user(user)}


@router.post("/api/notifications/read-all")
def api_mark_all_notifications_read(user: dict = Depends(require_api_auth)):
    updated = mark_all_read_for_user(user)
    return {"updated_count": updated}


@router.post("/api/notifications/{notif_id}/read")
def api_mark_notification_read(
    notif_id: int,
    user: dict = Depends(require_api_auth),
):
    if notif_id < 1:
        raise HTTPException(status_code=400, detail="Invalid notification ID.")
    row = mark_read_for_user(user, notif_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return {"updated": True, "notification": row}


@router.post("/api/notifications/{notif_id}/unread")
def api_mark_notification_unread(
    notif_id: int,
    user: dict = Depends(require_api_auth),
):
    if notif_id < 1:
        raise HTTPException(status_code=400, detail="Invalid notification ID.")
    row = mark_unread_for_user(user, notif_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return {"updated": True, "notification": row}
