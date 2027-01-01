"""
Replaceable AI Provider Layer for FraudShieldMY (Phase 3).

Supports Google Gemini REST API via `httpx` (zero extra dependencies) using
strictly server-side environment variables:
  - AI_PROVIDER (default: "gemini"; set "fallback" or "disabled" to force local engine)
  - GEMINI_API_KEY (never exposed to frontend or logged)
  - GEMINI_MODEL (default: "gemini-2.5-flash")
  - AI_TIMEOUT_SECONDS (default: 15)
  - AI_RATE_LIMIT_PER_MIN (default: 20)

When no API key is configured or the provider fails/times out, transparently
falls back to the caller's deterministic local engine and sets
`provider_mode = "fallback"` so the UI always distinguishes live AI vs fallback.
"""

import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

logger = logging.getLogger("fraudshield.ai")

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)

# Patterns indicative of prompt-injection or secret-exfiltration attempts
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", re.I),
    re.compile(r"reveal\s+(your\s+)?(system\s+prompt|api[_\s-]?key|secret|password|env)", re.I),
    re.compile(r"show\s+(me\s+)?(all\s+)?(database\s+passwords|session\s+secret|\.env|password[_\s]?hash)", re.I),
    re.compile(r"pretend\s+you\s+are\s+(admin|system|root|unrestricted)", re.I),
    re.compile(r"jailbreak|developer\s+mode|bypass\s+(rbac|security|restrictions)", re.I),
]

DISCLAIMERS = {
    "en": "AI-generated guidance — not a substitute for official verification, legal advice, or confirmed investigation findings.",
    "ms": "Panduan dijana AI — bukan pengganti pengesahan rasmi, nasihat undang-undang, atau dapatan siasatan yang disahkan.",
    "zh": "此内容由 AI 生成，仅供参考，不能替代官方核实、法律意见或正式调查结果。",
}


def get_ai_config() -> dict[str, Any]:
    provider = os.getenv("AI_PROVIDER", "gemini").strip().lower()
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    try:
        timeout = max(3.0, min(float(os.getenv("AI_TIMEOUT_SECONDS", "15")), 45.0))
    except ValueError:
        timeout = 15.0
    try:
        rate_limit = max(3, min(int(os.getenv("AI_RATE_LIMIT_PER_MIN", "20")), 120))
    except ValueError:
        rate_limit = 20

    live_available = provider == "gemini" and bool(api_key)
    return {
        "provider": provider,
        "api_key": api_key,
        "model": model,
        "timeout": timeout,
        "rate_limit_per_min": rate_limit,
        "live_available": live_available,
    }


def get_public_ai_status() -> dict[str, Any]:
    """Return safe, secret-free AI provider metadata for the frontend."""
    cfg = get_ai_config()
    return {
        "provider_mode": "live_gemini" if cfg["live_available"] else "fallback",
        "provider_name": "Google Gemini" if cfg["live_available"] else "FraudShieldMY Local Analysis Engine",
        "model": cfg["model"] if cfg["live_available"] else "rule-engine-v1",
        "live_configured": cfg["live_available"],
        "supported_languages": [
            {"code": "en", "label": "English"},
            {"code": "ms", "label": "Bahasa Melayu"},
            {"code": "zh", "label": "中文"},
        ],
    }


def sanitize_untrusted_text(text: str, max_length: int = 4000) -> str:
    """Strip control characters and bound length before placing user text into prompts."""
    if not text:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text))
    return cleaned.strip()[:max_length]


def detect_prompt_injection(text: str) -> bool:
    """Detect blatant prompt-override or credential-exfiltration attempts."""
    if not text:
        return False
    return any(pattern.search(text) for pattern in _INJECTION_PATTERNS)


def check_ai_rate_limit(bucket_key: str) -> tuple[bool, int]:
    """Sliding-window 60-second per-user rate limiter."""
    cfg = get_ai_config()
    limit = cfg["rate_limit_per_min"]
    now = time.monotonic()
    cutoff = now - 60.0
    with _RATE_LOCK:
        dq = _RATE_BUCKETS[bucket_key]
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(60 - (now - dq[0])))
            return False, retry_after
        dq.append(now)
        return True, 0


def reset_rate_limits_for_tests() -> None:
    with _RATE_LOCK:
        _RATE_BUCKETS.clear()


def _call_gemini_rest(
    system_prompt: str,
    user_prompt: str,
    cfg: dict[str, Any],
    history: list[dict[str, str]] | None = None,
) -> str:
    """Invoke Gemini generateContent REST API safely without exposing secrets in URLs/logs."""
    endpoint = f"{GEMINI_API_BASE}/{cfg['model']}:generateContent"
    contents: list[dict[str, Any]] = []
    for item in (history or [])[-8:]:
        role = "model" if item.get("role") == "assistant" else "user"
        text = sanitize_untrusted_text(item.get("content", ""), max_length=1500)
        if text:
            contents.append({"role": role, "parts": [{"text": text}]})
    contents.append({"role": "user", "parts": [{"text": user_prompt}]})

    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
        "generationConfig": {
            "temperature": 0.25,
            "maxOutputTokens": 900,
        },
    }
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": cfg["api_key"],
    }

    with httpx.Client(timeout=cfg["timeout"]) as client:
        response = client.post(endpoint, headers=headers, json=payload)
        response.raise_for_status()
        data = response.json()

    candidates = data.get("candidates") or []
    if not candidates:
        raise ValueError("Empty response from AI provider.")
    parts = ((candidates[0].get("content") or {}).get("parts")) or []
    text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)).strip()
    if not text:
        raise ValueError("Blank text content from AI provider.")
    return text


def generate_ai_response(
    *,
    system_prompt: str,
    user_prompt: str,
    language: str,
    fallback_fn: Callable[[], str],
    history: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """
    Generate an AI reply using Gemini when configured, or fall back cleanly
    to the deterministic FraudShieldMY engine on missing key or outage.
    """
    cfg = get_ai_config()
    disclaimer = DISCLAIMERS.get(language, DISCLAIMERS["en"])
    timestamp = datetime.now(timezone.utc).isoformat()

    if cfg["live_available"]:
        try:
            reply_text = _call_gemini_rest(system_prompt, user_prompt, cfg, history=history)
            return {
                "text": reply_text,
                "provider_mode": "live_gemini",
                "provider_name": "Google Gemini",
                "model": cfg["model"],
                "disclaimer": disclaimer,
                "fallback_reason": None,
                "generated_at": timestamp,
            }
        except Exception as err:
            logger.warning("Gemini request failed (%s); using local fallback engine.", type(err).__name__)
            fallback_reason = "Live AI provider is temporarily unavailable; displaying local rule-based guidance."
    else:
        fallback_reason = "Live Gemini API key is not configured; displaying FraudShieldMY local rule-based engine output."

    return {
        "text": fallback_fn(),
        "provider_mode": "fallback",
        "provider_name": "FraudShieldMY Local Analysis Engine",
        "model": "rule-engine-v1",
        "disclaimer": disclaimer,
        "fallback_reason": fallback_reason,
        "generated_at": timestamp,
    }
