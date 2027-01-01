"""
Replaceable AI Provider Layer for FraudShieldMY (Phase 3).

Supports three modes via strictly server-side environment variables:
  - AI_PROVIDER=ollama   -> Free local Ollama server (POST /api/chat via httpx, zero billing)
  - AI_PROVIDER=gemini   -> Google Gemini REST API (only when GEMINI_API_KEY is configured)
  - AI_PROVIDER=fallback -> Built-in deterministic FraudShieldMY Rule Engine (zero network calls)

When a configured generative provider is unavailable or times out, transparently
falls back to the deterministic local rule engine and sets `provider_mode = "fallback"`
so the UI always distinguishes generative AI from rule-based output.
"""

import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("fraudshield.ai")

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
DEFAULT_OLLAMA_BASE = "http://127.0.0.1:11434"
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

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


def _safe_ollama_base_url(raw: str) -> str:
    candidate = (raw or DEFAULT_OLLAMA_BASE).strip().rstrip("/")
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return DEFAULT_OLLAMA_BASE
    if parsed.hostname.lower() not in _LOOPBACK_HOSTS:
        logger.warning("OLLAMA_BASE_URL points to a non-loopback host; proceeding only as explicitly configured.")
    return candidate


def get_ai_config() -> dict[str, Any]:
    provider = os.getenv("AI_PROVIDER", "fallback").strip().lower()
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"

    ollama_base = _safe_ollama_base_url(os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE))
    ollama_model = os.getenv("OLLAMA_MODEL", "qwen2.5:3b").strip() or "qwen2.5:3b"
    try:
        ollama_timeout = max(5.0, min(float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "30")), 120.0))
    except ValueError:
        ollama_timeout = 30.0
    try:
        ollama_num_ctx = max(512, min(int(os.getenv("OLLAMA_NUM_CTX", "2048")), 8192))
    except ValueError:
        ollama_num_ctx = 2048

    try:
        timeout = max(3.0, min(float(os.getenv("AI_TIMEOUT_SECONDS", "15")), 45.0))
    except ValueError:
        timeout = 15.0
    try:
        rate_limit = max(3, min(int(os.getenv("AI_RATE_LIMIT_PER_MIN", "20")), 120))
    except ValueError:
        rate_limit = 20

    gemini_available = provider == "gemini" and bool(api_key)
    ollama_selected = provider == "ollama"

    return {
        "provider": provider,
        "api_key": api_key,
        "model": gemini_model,
        "timeout": timeout,
        "ollama_base_url": ollama_base,
        "ollama_model": ollama_model,
        "ollama_timeout": ollama_timeout,
        "ollama_num_ctx": ollama_num_ctx,
        "rate_limit_per_min": rate_limit,
        "live_available": gemini_available,
        "ollama_selected": ollama_selected,
    }


def get_public_ai_status() -> dict[str, Any]:
    """Return safe, secret-free AI provider metadata for the frontend."""
    cfg = get_ai_config()
    if cfg["ollama_selected"]:
        mode = "local_ollama"
        name = "Local Generative AI (Ollama)"
        model = cfg["ollama_model"]
        live_cfg = True
    elif cfg["live_available"]:
        mode = "live_gemini"
        name = "Google Gemini"
        model = cfg["model"]
        live_cfg = True
    else:
        mode = "fallback"
        name = "FraudShieldMY Local Rule Engine"
        model = "rule-engine-v1"
        live_cfg = False

    return {
        "provider_mode": mode,
        "provider_name": name,
        "model": model,
        "live_configured": live_cfg,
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


def _call_ollama_chat(
    system_prompt: str,
    user_prompt: str,
    cfg: dict[str, Any],
    history: list[dict[str, str]] | None = None,
) -> str:
    """Invoke a local Ollama server (/api/chat) via httpx — zero external API calls."""
    endpoint = f"{cfg['ollama_base_url']}/api/chat"
    messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
    for item in (history or [])[-8:]:
        role = "assistant" if item.get("role") == "assistant" else "user"
        text = sanitize_untrusted_text(item.get("content", ""), max_length=1500)
        if text:
            messages.append({"role": role, "content": text})
    messages.append({"role": "user", "content": user_prompt})

    payload = {
        "model": cfg["ollama_model"],
        "messages": messages,
        "stream": False,
        "options": {
            "num_ctx": cfg["ollama_num_ctx"],
            "temperature": 0.35,
        },
    }

    with httpx.Client(timeout=cfg["ollama_timeout"]) as client:
        response = client.post(endpoint, json=payload)
        response.raise_for_status()
        data = response.json()

    text = str(((data.get("message") or {}).get("content")) or "").strip()
    if not text:
        raise ValueError("Empty response from local Ollama model.")
    return text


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
    Generate a reply using the configured provider (`ollama` or `gemini`), or
    fall back transparently to the deterministic local rule engine.
    """
    cfg = get_ai_config()
    disclaimer = DISCLAIMERS.get(language, DISCLAIMERS["en"])
    timestamp = datetime.now(timezone.utc).isoformat()

    if cfg["ollama_selected"]:
        try:
            reply_text = _call_ollama_chat(system_prompt, user_prompt, cfg, history=history)
            return {
                "text": reply_text,
                "provider_mode": "local_ollama",
                "provider_name": "Local Generative AI (Ollama)",
                "model": cfg["ollama_model"],
                "disclaimer": disclaimer,
                "fallback_reason": None,
                "generated_at": timestamp,
            }
        except Exception as err:
            logger.warning("Local Ollama request failed (%s); using deterministic fallback.", type(err).__name__)
            fallback_reason = "Local Ollama service is unavailable; displaying FraudShieldMY rule-engine guidance."
    elif cfg["live_available"]:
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
        fallback_reason = "Using FraudShieldMY local rule-based engine (no external API calls)."

    return {
        "text": fallback_fn(),
        "provider_mode": "fallback",
        "provider_name": "FraudShieldMY Local Rule Engine",
        "model": "rule-engine-v1",
        "disclaimer": disclaimer,
        "fallback_reason": fallback_reason,
        "generated_at": timestamp,
    }
