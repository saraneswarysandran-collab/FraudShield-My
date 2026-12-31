import logging
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BASE_DIR / ".env")

logger = logging.getLogger("fraudshield")


def get_session_secret() -> str:
    secret = os.getenv("SESSION_SECRET", "").strip()
    if secret:
        return secret

    logger.warning(
        "SESSION_SECRET is not set in .env; using a temporary secret for this process. "
        "Set SESSION_SECRET in .env for persistent sessions."
    )
    return secrets.token_urlsafe(48)


def get_upload_dir() -> Path:
    configured = os.getenv("EVIDENCE_UPLOAD_DIR", "uploads/evidence").strip()
    path = Path(configured)
    if not path.is_absolute():
        path = (BASE_DIR / path).resolve()
    else:
        path = path.resolve()
    return path


def get_max_upload_bytes() -> int:
    raw = os.getenv("EVIDENCE_MAX_FILE_SIZE_MB", "10").strip()
    try:
        mb = max(1, min(int(raw), 50))
    except ValueError:
        mb = 10
    return mb * 1024 * 1024


def get_registration_code(env_var: str) -> str:
    return os.getenv(env_var, "").strip()
