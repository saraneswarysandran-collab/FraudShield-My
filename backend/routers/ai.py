"""
Phase 3 AI Router for FraudShieldMY (3A Chatbot, 3B Scam Risk Analyser,
3C Entity Verification Assistant, 3D Fraud Intelligence).

All routes require authentication; Fraud Intelligence endpoints strictly require
ADMIN or INVESTIGATOR role. Rate limiting applies to every AI generation endpoint.
"""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    build_login_redirect,
    get_session_user,
    require_api_auth,
    require_api_roles,
)
from backend.schemas.ai import (
    AIChatRequest,
    EntityVerifyAIRequest,
    FraudIntelSummaryRequest,
    ScamAnalysisRequest,
)
from backend.services.ai_assistant import (
    analyze_scam_message,
    chat_with_assistant,
    get_fraud_intelligence,
    get_suggested_questions,
    verify_entity_with_ai,
)
from backend.services.ai_provider import check_ai_rate_limit, get_public_ai_status

BASE_DIR = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(BASE_DIR / "frontend" / "templates"))

router = APIRouter(tags=["AI Assistant & Intelligence"])


def _enforce_rate_limit(user: dict, endpoint_tag: str) -> None:
    key = f"{user.get('role')}:{user.get('user_id')}:{endpoint_tag}"
    allowed, retry_after = check_ai_rate_limit(key)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"AI request limit reached. Please try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )


def _render_studio(request: Request, initial_tab: str, require_staff: bool = False):
    user = get_session_user(request)
    if not user:
        return RedirectResponse(url=build_login_redirect(request, "/login"), status_code=303)
    if require_staff and user["role"] not in (ROLE_ADMIN, ROLE_INVESTIGATOR):
        return templates.TemplateResponse(
            request=request,
            name="ai/studio.html",
            context={
                "title": "AI Tools | FraudShieldMY",
                "user": user,
                "active_page": "ai_studio",
                "initial_tab": "scam",
                "can_view_intel": False,
                "ai_status": get_public_ai_status(),
            },
            status_code=403,
        )
    return templates.TemplateResponse(
        request=request,
        name="ai/studio.html",
        context={
            "title": "AI Fraud Assistant & Intelligence | FraudShieldMY",
            "user": user,
            "active_page": "ai_studio",
            "initial_tab": initial_tab,
            "can_view_intel": user["role"] in (ROLE_ADMIN, ROLE_INVESTIGATOR),
            "ai_status": get_public_ai_status(),
        },
    )


# ==========================================================
# HTML PAGES
# ==========================================================

@router.get("/ai", response_class=HTMLResponse)
def ai_hub_page(request: Request):
    return _render_studio(request, initial_tab="scam")


@router.get("/ai/scam-analyser", response_class=HTMLResponse)
def ai_scam_page(request: Request):
    return _render_studio(request, initial_tab="scam")


@router.get("/ai/entity-assistant", response_class=HTMLResponse)
def ai_entity_page(request: Request):
    return _render_studio(request, initial_tab="entity")


@router.get("/ai/intelligence", response_class=HTMLResponse)
def ai_intelligence_page(request: Request):
    return _render_studio(request, initial_tab="intel", require_staff=True)


# ==========================================================
# API ENDPOINTS
# ==========================================================

@router.get("/api/ai/status")
def api_ai_status(language: str = "en", user: dict = Depends(require_api_auth)):
    status = get_public_ai_status()
    status["suggested_questions"] = get_suggested_questions(user["role"], language)
    status["role"] = user["role"]
    return status


@router.post("/api/ai/chat")
def api_ai_chat(payload: AIChatRequest, user: dict = Depends(require_api_auth)):
    _enforce_rate_limit(user, "chat")
    return chat_with_assistant(
        message=payload.message,
        language=payload.language,
        history=[h.model_dump() for h in payload.history],
        user=user,
    )


@router.post("/api/ai/analyze-scam")
def api_analyze_scam(payload: ScamAnalysisRequest, user: dict = Depends(require_api_auth)):
    _enforce_rate_limit(user, "scam")
    return analyze_scam_message(
        content=payload.content,
        channel=payload.channel,
        language=payload.language,
        user=user,
    )


@router.post("/api/ai/verify-entity")
def api_verify_entity_ai(payload: EntityVerifyAIRequest, user: dict = Depends(require_api_auth)):
    _enforce_rate_limit(user, "entity")
    return verify_entity_with_ai(
        entity_type=payload.entity_type,
        entity_value=payload.entity_value,
        context=payload.context,
        language=payload.language,
        user=user,
    )


@router.get("/api/ai/intelligence")
def api_ai_intelligence(
    language: str = "en",
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    _enforce_rate_limit(user, "intel")
    return get_fraud_intelligence(user=user, language=language)


@router.post("/api/ai/intelligence/summary")
def api_ai_intelligence_summary(
    payload: FraudIntelSummaryRequest,
    user: dict = Depends(require_api_roles(ROLE_ADMIN, ROLE_INVESTIGATOR)),
):
    _enforce_rate_limit(user, "intel")
    return get_fraud_intelligence(
        user=user,
        language=payload.language,
        question=payload.question,
    )
