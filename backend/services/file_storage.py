import re
import uuid
from pathlib import Path

from fastapi import HTTPException, UploadFile

from backend.core.config import get_max_upload_bytes, get_upload_dir

ALLOWED_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".txt",
    ".csv",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".mp3",
    ".wav",
    ".mp4",
}

CONTENT_TYPE_MAP = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".txt": "text/plain; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".doc": "application/msword",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xls": "application/vnd.ms-excel",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".mp4": "video/mp4",
}

SAFE_STORED_KEY = re.compile(r"^ev_[a-f0-9]{32}\.[a-z0-9]{2,5}$")


def _validate_file_signature(extension: str, content: bytes) -> bool:
    """Validate basic magic bytes for high-risk common formats."""
    if not content:
        return False
    if extension == ".pdf":
        return content.startswith(b"%PDF-")
    if extension == ".png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if extension in (".jpg", ".jpeg"):
        return content.startswith(b"\xff\xd8\xff")
    if extension == ".gif":
        return content.startswith((b"GIF87a", b"GIF89a"))
    if extension == ".webp":
        return len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    if extension in (".docx", ".xlsx"):
        return content.startswith(b"PK\x03\x04")
    if extension in (".txt", ".csv"):
        return b"\x00" not in content[:1024]
    # Reject obvious Windows/ELF executables regardless of extension
    if content.startswith((b"MZ", b"\x7fELF", b"#!/")):
        return False
    return True


def _sanitize_original_name(filename: str) -> str:
    base = Path(filename).name
    if "\x00" in base or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid filename.")
    return base


async def save_evidence_file(upload: UploadFile) -> str:
    """
    Validate and securely store an uploaded evidence file outside /static.
    Returns only a safe server-generated storage key (never a filesystem path).
    """
    if not upload or not upload.filename:
        raise HTTPException(status_code=400, detail="No file provided.")

    safe_name = _sanitize_original_name(upload.filename)
    extension = Path(safe_name).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{extension or 'unknown'}'. Allowed types: {allowed}."
        )

    max_bytes = get_max_upload_bytes()
    content = await upload.read(max_bytes + 1)

    if len(content) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    if len(content) > max_bytes:
        max_mb = max_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the maximum allowed size of {max_mb} MB."
        )

    if not _validate_file_signature(extension, content):
        raise HTTPException(
            status_code=400,
            detail="File content does not match the declared file extension or is not permitted."
        )

    upload_dir = get_upload_dir()
    upload_dir.mkdir(parents=True, exist_ok=True)

    stored_key = f"ev_{uuid.uuid4().hex}{extension}"
    destination = (upload_dir / stored_key).resolve()

    if destination.parent != upload_dir.resolve():
        raise HTTPException(status_code=400, detail="Invalid storage destination.")

    destination.write_bytes(content)
    return stored_key


def resolve_safe_file_path(stored_key: str | None) -> Path:
    """
    Resolve a stored evidence file key strictly inside the configured upload directory.
    Blocks arbitrary filesystem paths and path traversal attempts.
    """
    if not stored_key or not SAFE_STORED_KEY.match(stored_key):
        raise HTTPException(
            status_code=404,
            detail="No downloadable file is attached to this evidence record."
        )

    upload_dir = get_upload_dir().resolve()
    target = (upload_dir / stored_key).resolve()

    if target.parent != upload_dir:
        raise HTTPException(status_code=400, detail="Invalid evidence file reference.")

    if not target.is_file():
        raise HTTPException(status_code=404, detail="Evidence file could not be found on the server.")

    return target


def get_media_type(stored_key: str) -> str:
    return CONTENT_TYPE_MAP.get(Path(stored_key).suffix.lower(), "application/octet-stream")


def delete_stored_file(stored_key: str | None) -> None:
    """Safely delete an uploaded evidence file key if it exists inside upload dir."""
    if not stored_key or not SAFE_STORED_KEY.match(stored_key):
        return
    try:
        upload_dir = get_upload_dir().resolve()
        target = (upload_dir / stored_key).resolve()
        if target.parent == upload_dir and target.is_file():
            target.unlink()
    except OSError:
        pass
