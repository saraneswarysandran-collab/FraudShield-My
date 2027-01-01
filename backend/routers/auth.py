from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    ROLE_USER,
    get_dashboard_for_role,
    get_login_for_role,
    get_session_user,
    require_api_auth,
    set_login_session,
)
from backend.schemas.auth import (
    ForgotPasswordRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    PublicRegisterRequest,
    ResetPasswordRequest,
    StaffRegisterRequest,
)
from backend.services.auth_service import (
    authenticate_account,
    change_own_password,
    get_own_profile,
    register_public_user,
    register_staff_account,
    update_own_profile,
)
from backend.services.notification_events import notify_user_registered
from backend.services.password_reset_service import (
    consume_reset_token_and_update_password,
    request_password_reset,
    validate_reset_token,
)

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter()


def _format_validation_error(error: ValidationError) -> str:
    messages = []
    for err in error.errors():
        msg = err.get("msg", "Invalid input.")
        if msg.startswith("Value error, "):
            msg = msg.replace("Value error, ", "", 1)
        messages.append(msg)
    return " ".join(messages) if messages else "Please check your input and try again."


def _safe_next_url(next_url: Optional[str], fallback: str) -> str:
    if (
        next_url
        and next_url.startswith("/")
        and not next_url.startswith("//")
        and "\\" not in next_url
    ):
        return next_url
    return fallback


def _render_login(
    request: Request,
    portal_role: Optional[str],
    title: str,
    eyebrow: str,
    heading: str,
    subtitle: str,
    action_url: str,
    register_url: str,
    register_label: str,
    accent_class: str = "",
    error: Optional[str] = None,
    success: Optional[str] = None,
    next_url: str = "",
    status_code: int = 200,
):
    return templates.TemplateResponse(
        request=request,
        name="auth/login.html",
        context={
            "title": title,
            "portal_role": portal_role,
            "eyebrow": eyebrow,
            "heading": heading,
            "subtitle": subtitle,
            "action_url": action_url,
            "register_url": register_url,
            "register_label": register_label,
            "accent_class": accent_class,
            "error": error,
            "success": success,
            "next_url": next_url,
        },
        status_code=status_code,
    )


def _render_register(
    request: Request,
    portal_role: str,
    title: str,
    eyebrow: str,
    heading: str,
    subtitle: str,
    action_url: str,
    login_url: str,
    accent_class: str = "",
    error: Optional[str] = None,
    success: Optional[str] = None,
    form_data: Optional[dict] = None,
    status_code: int = 200,
):
    return templates.TemplateResponse(
        request=request,
        name="auth/register.html",
        context={
            "title": title,
            "portal_role": portal_role,
            "eyebrow": eyebrow,
            "heading": heading,
            "subtitle": subtitle,
            "action_url": action_url,
            "login_url": login_url,
            "accent_class": accent_class,
            "error": error,
            "success": success,
            "form_data": form_data or {},
        },
        status_code=status_code,
    )


# ==========================================================
# USER / UNIFIED LOGIN
# ==========================================================

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "", registered: str = "", reset: str = ""):
    user = get_session_user(request)
    if user:
        return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)
    if reset:
        success_msg = "Password reset successfully. Please sign in with your new password."
    elif registered:
        success_msg = "Account created successfully. Please sign in."
    else:
        success_msg = None
    return _render_login(
        request=request,
        portal_role=None,
        title="Sign In | FraudShieldMY",
        eyebrow="PUBLIC USER PORTAL",
        heading="Sign in to your account",
        subtitle="Enter your username or email to access FraudShieldMY.",
        action_url="/login",
        register_url="/register",
        register_label="Create a public account",
        success=success_msg,
        next_url=next,
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form(default=""),
):
    try:
        account, error, code = authenticate_account(username, password, expected_role=None)
    except HTTPException as exc:
        account, error, code = None, exc.detail, exc.status_code

    if error or not account:
        return _render_login(
            request=request,
            portal_role=None,
            title="Sign In | FraudShieldMY",
            eyebrow="PUBLIC USER PORTAL",
            heading="Sign in to your account",
            subtitle="Enter your username or email to access FraudShieldMY.",
            action_url="/login",
            register_url="/register",
            register_label="Create a public account",
            error=error,
            next_url=next,
            status_code=code,
        )

    set_login_session(request, account)
    target = _safe_next_url(next, get_dashboard_for_role(account["role"]))
    return RedirectResponse(url=target, status_code=303)


# ==========================================================
# PUBLIC USER REGISTRATION
# ==========================================================

@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    user = get_session_user(request)
    if user:
        return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)
    return _render_register(
        request=request,
        portal_role=ROLE_USER,
        title="Create Account | FraudShieldMY",
        eyebrow="PUBLIC REGISTRATION",
        heading="Create your account",
        subtitle="Register to verify suspicious entities and submit verification requests.",
        action_url="/register",
        login_url="/login",
    )


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    full_name: str = Form(...),
    username: str = Form(...),
    email: str = Form(...),
    phone_number: str = Form(default=""),
    password: str = Form(...),
    confirm_password: str = Form(...),
):
    form_data = {
        "full_name": full_name,
        "username": username,
        "email": email,
        "phone_number": phone_number,
    }
    try:
        payload = PublicRegisterRequest(
            full_name=full_name,
            username=username,
            email=email,
            phone_number=phone_number or None,
            password=password,
            confirm_password=confirm_password,
        )
        created_user = register_public_user(
            full_name=payload.full_name,
            username=payload.username,
            email=str(payload.email),
            password=payload.password,
            phone_number=payload.phone_number,
        )
        notify_user_registered(created_user["user_id"])
        return RedirectResponse(url="/login?registered=1", status_code=303)
    except ValidationError as err:
        return _render_register(
            request=request,
            portal_role=ROLE_USER,
            title="Create Account | FraudShieldMY",
            eyebrow="PUBLIC REGISTRATION",
            heading="Create your account",
            subtitle="Register to verify suspicious entities and submit verification requests.",
            action_url="/register",
            login_url="/login",
            error=_format_validation_error(err),
            form_data=form_data,
            status_code=400,
        )
    except HTTPException as err:
        return _render_register(
            request=request,
            portal_role=ROLE_USER,
            title="Create Account | FraudShieldMY",
            eyebrow="PUBLIC REGISTRATION",
            heading="Create your account",
            subtitle="Register to verify suspicious entities and submit verification requests.",
            action_url="/register",
            login_url="/login",
            error=err.detail,
            form_data=form_data,
            status_code=err.status_code,
        )


# ==========================================================
# INVESTIGATOR LOGIN & REGISTRATION
# ==========================================================

@router.get("/investigator/login", response_class=HTMLResponse)
def investigator_login_page(request: Request, next: str = "", registered: str = "", reset: str = ""):
    user = get_session_user(request)
    if user:
        return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)
    if reset:
        success_msg = "Password reset successfully. Please sign in with your new password."
    elif registered:
        success_msg = "Investigator account created. Please sign in."
    else:
        success_msg = None
    return _render_login(
        request=request,
        portal_role=ROLE_INVESTIGATOR,
        title="Investigator Sign In | FraudShieldMY",
        eyebrow="INVESTIGATOR PORTAL",
        heading="Investigator sign in",
        subtitle="Access verification queues, suspicious entities, and evidence management.",
        action_url="/investigator/login",
        register_url="/investigator/register",
        register_label="Register as investigator (invite code required)",
        accent_class="portal-investigator",
        success=success_msg,
        next_url=next,
    )


@router.post("/investigator/login", response_class=HTMLResponse)
def investigator_login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form(default=""),
):
    try:
        account, error, code = authenticate_account(
            username, password, expected_role=ROLE_INVESTIGATOR
        )
    except HTTPException as exc:
        account, error, code = None, exc.detail, exc.status_code

    if error or not account:
        return _render_login(
            request=request,
            portal_role=ROLE_INVESTIGATOR,
            title="Investigator Sign In | FraudShieldMY",
            eyebrow="INVESTIGATOR PORTAL",
            heading="Investigator sign in",
            subtitle="Access verification queues, suspicious entities, and evidence management.",
            action_url="/investigator/login",
            register_url="/investigator/register",
            register_label="Register as investigator (invite code required)",
            accent_class="portal-investigator",
            error=error,
            next_url=next,
            status_code=code,
        )

    set_login_session(request, account)
    target = _safe_next_url(next, "/investigator/dashboard")
    return RedirectResponse(url=target, status_code=303)


@router.get("/staff/register", response_class=HTMLResponse)
def staff_register_alias():
    return RedirectResponse(url="/investigator/register", status_code=302)


@router.get("/investigator/register", response_class=HTMLResponse)
def investigator_register_page(request: Request):
    user = get_session_user(request)
    if user:
        return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)
    return _render_register(
        request=request,
        portal_role=ROLE_INVESTIGATOR,
        title="Investigator Registration | FraudShieldMY",
        eyebrow="RESTRICTED STAFF REGISTRATION",
        heading="Investigator registration",
        subtitle="Authorised FraudShieldMY investigators require a valid registration code.",
        action_url="/investigator/register",
        login_url="/investigator/login",
        accent_class="portal-investigator",
    )


@router.post("/investigator/register", response_class=HTMLResponse)
def investigator_register_submit(
    request: Request,
    full_name: str = Form(...),
    username: str = Form(...),
    email: str = Form(...),
    department: str = Form(default=""),
    position: str = Form(default=""),
    registration_code: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
):
    form_data = {
        "full_name": full_name,
        "username": username,
        "email": email,
        "department": department,
        "position": position,
    }
    try:
        payload = StaffRegisterRequest(
            full_name=full_name,
            username=username,
            email=email,
            department=department or None,
            position=position or None,
            registration_code=registration_code,
            password=password,
            confirm_password=confirm_password,
        )
        register_staff_account(
            full_name=payload.full_name,
            username=payload.username,
            email=str(payload.email),
            password=payload.password,
            staff_role=ROLE_INVESTIGATOR,
            registration_code=payload.registration_code,
            department=payload.department,
            position=payload.position,
        )
        return RedirectResponse(url="/investigator/login?registered=1", status_code=303)
    except ValidationError as err:
        return _render_register(
            request=request,
            portal_role=ROLE_INVESTIGATOR,
            title="Investigator Registration | FraudShieldMY",
            eyebrow="RESTRICTED STAFF REGISTRATION",
            heading="Investigator registration",
            subtitle="Authorised FraudShieldMY investigators require a valid registration code.",
            action_url="/investigator/register",
            login_url="/investigator/login",
            accent_class="portal-investigator",
            error=_format_validation_error(err),
            form_data=form_data,
            status_code=400,
        )
    except HTTPException as err:
        return _render_register(
            request=request,
            portal_role=ROLE_INVESTIGATOR,
            title="Investigator Registration | FraudShieldMY",
            eyebrow="RESTRICTED STAFF REGISTRATION",
            heading="Investigator registration",
            subtitle="Authorised FraudShieldMY investigators require a valid registration code.",
            action_url="/investigator/register",
            login_url="/investigator/login",
            accent_class="portal-investigator",
            error=err.detail,
            form_data=form_data,
            status_code=err.status_code,
        )


# ==========================================================
# ADMINISTRATOR LOGIN & REGISTRATION
# ==========================================================

@router.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request, next: str = "", registered: str = "", reset: str = ""):
    user = get_session_user(request)
    if user:
        return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)
    if reset:
        success_msg = "Password reset successfully. Please sign in with your new password."
    elif registered:
        success_msg = "Administrator account created. Please sign in."
    else:
        success_msg = None
    return _render_login(
        request=request,
        portal_role=ROLE_ADMIN,
        title="Administrator Sign In | FraudShieldMY",
        eyebrow="ADMINISTRATOR CONSOLE",
        heading="Administrator sign in",
        subtitle="Restricted access for FraudShieldMY system administrators.",
        action_url="/admin/login",
        register_url="/admin/register",
        register_label="Register as administrator (admin code required)",
        accent_class="portal-admin",
        success=success_msg,
        next_url=next,
    )


@router.post("/admin/login", response_class=HTMLResponse)
def admin_login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form(default=""),
):
    try:
        account, error, code = authenticate_account(
            username, password, expected_role=ROLE_ADMIN
        )
    except HTTPException as exc:
        account, error, code = None, exc.detail, exc.status_code

    if error or not account:
        return _render_login(
            request=request,
            portal_role=ROLE_ADMIN,
            title="Administrator Sign In | FraudShieldMY",
            eyebrow="ADMINISTRATOR CONSOLE",
            heading="Administrator sign in",
            subtitle="Restricted access for FraudShieldMY system administrators.",
            action_url="/admin/login",
            register_url="/admin/register",
            register_label="Register as administrator (admin code required)",
            accent_class="portal-admin",
            error=error,
            next_url=next,
            status_code=code,
        )

    set_login_session(request, account)
    target = _safe_next_url(next, "/admin/dashboard")
    return RedirectResponse(url=target, status_code=303)


@router.get("/admin/register", response_class=HTMLResponse)
def admin_register_page(request: Request):
    user = get_session_user(request)
    if user:
        return RedirectResponse(url=get_dashboard_for_role(user["role"]), status_code=303)
    return _render_register(
        request=request,
        portal_role=ROLE_ADMIN,
        title="Administrator Registration | FraudShieldMY",
        eyebrow="RESTRICTED ADMIN REGISTRATION",
        heading="Administrator registration",
        subtitle="Requires the protected administrator authorisation code.",
        action_url="/admin/register",
        login_url="/admin/login",
        accent_class="portal-admin",
    )


@router.post("/admin/register", response_class=HTMLResponse)
def admin_register_submit(
    request: Request,
    full_name: str = Form(...),
    username: str = Form(...),
    email: str = Form(...),
    department: str = Form(default=""),
    position: str = Form(default=""),
    registration_code: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
):
    form_data = {
        "full_name": full_name,
        "username": username,
        "email": email,
        "department": department,
        "position": position,
    }
    try:
        payload = StaffRegisterRequest(
            full_name=full_name,
            username=username,
            email=email,
            department=department or None,
            position=position or None,
            registration_code=registration_code,
            password=password,
            confirm_password=confirm_password,
        )
        register_staff_account(
            full_name=payload.full_name,
            username=payload.username,
            email=str(payload.email),
            password=payload.password,
            staff_role=ROLE_ADMIN,
            registration_code=payload.registration_code,
            department=payload.department,
            position=payload.position,
        )
        return RedirectResponse(url="/admin/login?registered=1", status_code=303)
    except ValidationError as err:
        return _render_register(
            request=request,
            portal_role=ROLE_ADMIN,
            title="Administrator Registration | FraudShieldMY",
            eyebrow="RESTRICTED ADMIN REGISTRATION",
            heading="Administrator registration",
            subtitle="Requires the protected administrator authorisation code.",
            action_url="/admin/register",
            login_url="/admin/login",
            accent_class="portal-admin",
            error=_format_validation_error(err),
            form_data=form_data,
            status_code=400,
        )
    except HTTPException as err:
        return _render_register(
            request=request,
            portal_role=ROLE_ADMIN,
            title="Administrator Registration | FraudShieldMY",
            eyebrow="RESTRICTED ADMIN REGISTRATION",
            heading="Administrator registration",
            subtitle="Requires the protected administrator authorisation code.",
            action_url="/admin/register",
            login_url="/admin/login",
            accent_class="portal-admin",
            error=err.detail,
            form_data=form_data,
            status_code=err.status_code,
        )


# ==========================================================
# FORGOT PASSWORD & RESET PASSWORD
# ==========================================================

@router.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="auth/forgot_password.html",
        context={
            "title": "Forgot Password | FraudShieldMY",
            "error": None,
            "success": None,
            "email_value": "",
        },
    )


@router.post("/forgot-password", response_class=HTMLResponse)
def forgot_password_submit(
    request: Request,
    email: str = Form(...),
):
    client_ip = request.client.host if request.client else "unknown"
    try:
        payload = ForgotPasswordRequest(email=email)
        result = request_password_reset(str(payload.email), request_ip=client_ip)
        if result.get("rate_limited"):
            return templates.TemplateResponse(
                request=request,
                name="auth/forgot_password.html",
                context={
                    "title": "Forgot Password | FraudShieldMY",
                    "error": result["message"],
                    "success": None,
                    "email_value": email.strip(),
                },
                status_code=429,
            )
        return templates.TemplateResponse(
            request=request,
            name="auth/forgot_password.html",
            context={
                "title": "Forgot Password | FraudShieldMY",
                "error": None,
                "success": result["message"],
                "email_value": "",
            },
        )
    except ValidationError as err:
        return templates.TemplateResponse(
            request=request,
            name="auth/forgot_password.html",
            context={
                "title": "Forgot Password | FraudShieldMY",
                "error": _format_validation_error(err),
                "success": None,
                "email_value": email.strip(),
            },
            status_code=400,
        )
    except HTTPException as err:
        return templates.TemplateResponse(
            request=request,
            name="auth/forgot_password.html",
            context={
                "title": "Forgot Password | FraudShieldMY",
                "error": err.detail,
                "success": None,
                "email_value": email.strip(),
            },
            status_code=err.status_code,
        )


@router.get("/reset-password", response_class=HTMLResponse)
def reset_password_page(request: Request, token: str = ""):
    valid, err_msg = validate_reset_token(token)
    return templates.TemplateResponse(
        request=request,
        name="auth/reset_password.html",
        context={
            "title": "Reset Password | FraudShieldMY",
            "token": token if valid else "",
            "token_valid": valid,
            "error": None if valid else err_msg,
            "success": None,
        },
        status_code=200 if valid else 400,
    )


@router.post("/reset-password", response_class=HTMLResponse)
def reset_password_submit(
    request: Request,
    token: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
):
    try:
        payload = ResetPasswordRequest(
            token=token,
            password=password,
            confirm_password=confirm_password,
        )
    except ValidationError as err:
        valid, tok_err = validate_reset_token(token)
        return templates.TemplateResponse(
            request=request,
            name="auth/reset_password.html",
            context={
                "title": "Reset Password | FraudShieldMY",
                "token": token if valid else "",
                "token_valid": valid,
                "error": _format_validation_error(err) if valid else tok_err,
                "success": None,
            },
            status_code=400,
        )

    try:
        reset_result = consume_reset_token_and_update_password(
            payload.token,
            payload.password,
            include_role=True,
        )
        if len(reset_result) == 3:
            ok, message, resolved_role = reset_result
        else:
            ok, message = reset_result
            resolved_role = None
    except HTTPException as err:
        return templates.TemplateResponse(
            request=request,
            name="auth/reset_password.html",
            context={
                "title": "Reset Password | FraudShieldMY",
                "token": "",
                "token_valid": False,
                "error": err.detail,
                "success": None,
            },
            status_code=err.status_code,
        )

    if not ok:
        return templates.TemplateResponse(
            request=request,
            name="auth/reset_password.html",
            context={
                "title": "Reset Password | FraudShieldMY",
                "token": "",
                "token_valid": False,
                "error": message,
                "success": None,
            },
            status_code=400,
        )

    request.session.clear()
    login_url = get_login_for_role(resolved_role)
    response = RedirectResponse(url=f"{login_url}?reset=1", status_code=303)
    response.delete_cookie(
        key="fraudshield_session",
        path="/",
        httponly=True,
        samesite="lax",
    )
    return response


# ==========================================================
# LOGOUT
# ==========================================================

@router.post("/logout")
@router.get("/logout")
def logout(request: Request):
    request.session.clear()
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie(
        key="fraudshield_session",
        path="/",
        httponly=True,
        samesite="lax",
    )
    return response


# ==========================================================
# PROFILE & ACCOUNT API
# ==========================================================

@router.get("/api/auth/me", tags=["Authentication"])
def api_me(user: dict = Depends(require_api_auth)):
    return get_own_profile(user)


@router.put("/api/auth/profile", tags=["Authentication"])
def api_update_profile(
    request: Request,
    payload: ProfileUpdateRequest,
    user: dict = Depends(require_api_auth),
):
    updated = update_own_profile(
        session_user=user,
        full_name=payload.full_name,
        username=payload.username,
        email=str(payload.email),
        phone_number=payload.phone_number,
        department=payload.department,
        position=payload.position,
    )
    request.session["full_name"] = updated["full_name"]
    request.session["username"] = updated["username"]
    request.session["email"] = updated["email"]
    return {"message": "Profile updated successfully.", "profile": updated}


@router.post("/api/auth/change-password", tags=["Authentication"])
def api_change_password(
    payload: PasswordChangeRequest,
    user: dict = Depends(require_api_auth),
):
    return change_own_password(
        session_user=user,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
