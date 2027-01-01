import secrets
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException, Request

from backend.core.config import get_registration_code

ROLE_USER = "USER"
ROLE_INVESTIGATOR = "INVESTIGATOR"
ROLE_ADMIN = "ADMIN"

STAFF_ROLES = {ROLE_INVESTIGATOR, ROLE_ADMIN}
ALL_ROLES = {ROLE_USER, ROLE_INVESTIGATOR, ROLE_ADMIN}

ROLE_DASHBOARD_MAP = {
    ROLE_USER: "/user/dashboard",
    ROLE_INVESTIGATOR: "/investigator/dashboard",
    ROLE_ADMIN: "/admin/dashboard",
}

ROLE_LOGIN_MAP = {
    ROLE_USER: "/login",
    ROLE_INVESTIGATOR: "/investigator/login",
    ROLE_ADMIN: "/admin/login",
}


def get_session_user(request: Request) -> dict[str, Any] | None:
    """Return the authenticated session user dictionary or None."""
    user_id = request.session.get("user_id")
    role = request.session.get("role")
    username = request.session.get("username")

    if not user_id or role not in ALL_ROLES or not username:
        return None

    account_type = "STAFF" if role in STAFF_ROLES else "USER"
    login_at = request.session.get("login_at")
    if login_at is not None:
        from backend.services.password_reset_service import is_session_invalidated_by_reset
        if is_session_invalidated_by_reset(account_type, int(user_id), float(login_at)):
            request.session.clear()
            return None

    return {
        "user_id": int(user_id),
        "username": username,
        "full_name": request.session.get("full_name") or username,
        "email": request.session.get("email") or "",
        "role": role,
        "account_type": account_type,
    }


def get_dashboard_for_role(role: str | None) -> str:
    return ROLE_DASHBOARD_MAP.get(role or "", "/login")


def get_login_for_role(role: str | None) -> str:
    return ROLE_LOGIN_MAP.get(role or "", "/login")


def set_login_session(request: Request, account: dict[str, Any]) -> None:
    """Rotate and populate the session cookie safely."""
    request.session.clear()
    request.session["user_id"] = int(account["id"])
    request.session["username"] = account["username"]
    request.session["full_name"] = account["full_name"]
    request.session["email"] = account.get("email", "")
    request.session["role"] = account["role"]
    request.session["account_type"] = "STAFF" if account["role"] in STAFF_ROLES else "USER"
    request.session["login_at"] = datetime.now(timezone.utc).timestamp()


def require_api_auth(request: Request) -> dict[str, Any]:
    """Ensure an API caller is authenticated."""
    user = get_session_user(request)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please sign in first."
        )
    return user


def require_api_roles(*allowed_roles: str):
    """FastAPI dependency factory enforcing backend RBAC for API routes."""
    allowed = set(allowed_roles)

    def dependency(request: Request) -> dict[str, Any]:
        user = require_api_auth(request)
        if user["role"] not in allowed:
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to perform this action."
            )
        return user

    return dependency


def build_login_redirect(request: Request, login_path: str = "/login") -> str:
    next_url = request.url.path
    if request.url.query:
        next_url = f"{next_url}?{request.url.query}"
    if next_url.startswith("/") and not next_url.startswith("//"):
        return f"{login_path}?next={quote(next_url, safe='')}"
    return login_path


def verify_registration_code(submitted_code: str | None, env_var: str) -> bool:
    """
    Validate a restricted registration code using constant-time comparison.
    Fails closed if the environment variable is unset or empty.
    """
    expected = get_registration_code(env_var)
    if not expected or not submitted_code:
        return False
    return secrets.compare_digest(submitted_code.strip(), expected)
