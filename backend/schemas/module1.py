from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr, Field, field_validator

from backend.schemas.auth import (
    validate_password_strength,
    validate_phone_value,
    validate_username_value,
)

ALLOWED_USER_STATUSES = ("ACTIVE", "INACTIVE", "SUSPENDED")
ALLOWED_STAFF_ROLES = ("ADMIN", "INVESTIGATOR")

ALLOWED_SUSPICIOUS_TYPES = (
    "PHONE_NUMBER",
    "BANK_ACCOUNT",
    "WEBSITE",
    "EMAIL",
    "SOCIAL_MEDIA",
    "E_WALLET",
    "CRYPTO_WALLET",
    "OTHER",
)
ALLOWED_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
ALLOWED_VERIFICATION_STATUSES = (
    "PENDING",
    "IN_REVIEW",
    "VERIFIED",
    "FALSE_POSITIVE",
    "FLAGGED",
)
ALLOWED_CURRENT_STATUSES = (
    "ACTIVE",
    "UNDER_REVIEW",
    "BLOCKED",
    "RESOLVED",
    "CLEARED",
)
ALLOWED_REQUEST_STATUSES = (
    "PENDING",
    "IN_REVIEW",
    "VERIFIED",
    "REJECTED",
    "ESCALATED",
)


def _normalize_enum(value: Optional[str], allowed: tuple[str, ...], label: str) -> Optional[str]:
    if value is None:
        return None
    normalized = value.strip().upper().replace(" ", "_")
    if not normalized:
        return None
    if normalized not in allowed:
        raise ValueError(f"Invalid {label}. Allowed values: {', '.join(allowed)}.")
    return normalized


class UserCreateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    phone_number: Optional[str] = Field(default=None, max_length=20)
    account_status: str = Field(default="ACTIVE", max_length=20)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        return validate_username_value(v)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)

    @field_validator("phone_number")
    @classmethod
    def check_phone(cls, v: Optional[str]) -> Optional[str]:
        return validate_phone_value(v)

    @field_validator("account_status")
    @classmethod
    def check_status(cls, v: str) -> str:
        return _normalize_enum(v, ALLOWED_USER_STATUSES, "account status") or "ACTIVE"


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    username: Optional[str] = Field(default=None, min_length=3, max_length=50)
    email: Optional[EmailStr] = None
    phone_number: Optional[str] = Field(default=None, max_length=20)
    account_status: Optional[str] = Field(default=None, max_length=20)
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("username")
    @classmethod
    def check_username(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return validate_username_value(v)

    @field_validator("phone_number")
    @classmethod
    def check_phone(cls, v: Optional[str]) -> Optional[str]:
        return validate_phone_value(v)

    @field_validator("account_status")
    @classmethod
    def check_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_USER_STATUSES, "account status")

    @field_validator("password")
    @classmethod
    def check_password(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        return validate_password_strength(v)


class UserStatusRequest(BaseModel):
    account_status: str = Field(..., max_length=20)

    @field_validator("account_status")
    @classmethod
    def check_status(cls, v: str) -> str:
        result = _normalize_enum(v, ALLOWED_USER_STATUSES, "account status")
        if not result:
            raise ValueError("Account status is required.")
        return result


class StaffCreateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    staff_role: str = Field(..., max_length=50)
    department: Optional[str] = Field(default=None, max_length=100)
    position: Optional[str] = Field(default=None, max_length=100)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        return validate_username_value(v)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)

    @field_validator("staff_role")
    @classmethod
    def check_role(cls, v: str) -> str:
        result = _normalize_enum(v, ALLOWED_STAFF_ROLES, "staff role")
        if not result:
            raise ValueError("Staff role is required.")
        return result

    @field_validator("department", "position")
    @classmethod
    def strip_optional_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class StaffUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    username: Optional[str] = Field(default=None, min_length=3, max_length=50)
    email: Optional[EmailStr] = None
    staff_role: Optional[str] = Field(default=None, max_length=50)
    department: Optional[str] = Field(default=None, max_length=100)
    position: Optional[str] = Field(default=None, max_length=100)
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("username")
    @classmethod
    def check_username(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return validate_username_value(v)

    @field_validator("staff_role")
    @classmethod
    def check_role(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_STAFF_ROLES, "staff role")

    @field_validator("department", "position")
    @classmethod
    def strip_optional_text(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None

    @field_validator("password")
    @classmethod
    def check_password(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        return validate_password_strength(v)


class VerificationRequestCreate(BaseModel):
    report_id: int = Field(..., ge=1)
    staff_id: Optional[int] = Field(default=None, ge=1)
    verification_notes: Optional[str] = Field(default=None, max_length=1000)
    request_status: str = Field(default="PENDING", max_length=30)
    verified_date: Optional[datetime] = None

    @field_validator("verification_notes")
    @classmethod
    def strip_notes(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None

    @field_validator("request_status")
    @classmethod
    def check_status(cls, v: str) -> str:
        return _normalize_enum(v, ALLOWED_REQUEST_STATUSES, "request status") or "PENDING"


class VerificationRequestUpdate(BaseModel):
    report_id: Optional[int] = Field(default=None, ge=1)
    staff_id: Optional[int] = Field(default=None, ge=1)
    verification_notes: Optional[str] = Field(default=None, max_length=1000)
    request_status: Optional[str] = Field(default=None, max_length=30)
    verified_date: Optional[datetime] = None

    @field_validator("verification_notes")
    @classmethod
    def strip_notes(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None

    @field_validator("request_status")
    @classmethod
    def check_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_REQUEST_STATUSES, "request status")


class SuspiciousCreateRequest(BaseModel):
    request_id: Optional[int] = Field(default=None, ge=1)
    report_id: Optional[int] = Field(default=None, ge=1)
    staff_id: Optional[int] = Field(default=None, ge=1)
    verification_notes: Optional[str] = Field(default=None, max_length=1000)
    suspicious_type: str = Field(..., max_length=50)
    suspicious_value: str = Field(..., min_length=2, max_length=500)
    verification_status: Optional[str] = Field(default="PENDING", max_length=30)
    risk_level: Optional[str] = Field(default="MEDIUM", max_length=30)
    current_status: Optional[str] = Field(default="UNDER_REVIEW", max_length=30)

    @field_validator("suspicious_type")
    @classmethod
    def check_type(cls, v: str) -> str:
        result = _normalize_enum(v, ALLOWED_SUSPICIOUS_TYPES, "suspicious type")
        if not result:
            raise ValueError("Suspicious type is required.")
        return result

    @field_validator("suspicious_value")
    @classmethod
    def check_value(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Suspicious value must be at least 2 characters long.")
        return cleaned

    @field_validator("verification_status")
    @classmethod
    def check_v_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_VERIFICATION_STATUSES, "verification status")

    @field_validator("risk_level")
    @classmethod
    def check_risk(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_RISK_LEVELS, "risk level")

    @field_validator("current_status")
    @classmethod
    def check_c_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_CURRENT_STATUSES, "current status")

    @field_validator("verification_notes")
    @classmethod
    def strip_notes(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class SuspiciousUpdateRequest(BaseModel):
    request_id: Optional[int] = Field(default=None, ge=1)
    suspicious_type: Optional[str] = Field(default=None, max_length=50)
    suspicious_value: Optional[str] = Field(default=None, min_length=2, max_length=500)
    verification_status: Optional[str] = Field(default=None, max_length=30)
    risk_level: Optional[str] = Field(default=None, max_length=30)
    current_status: Optional[str] = Field(default=None, max_length=30)

    @field_validator("suspicious_type")
    @classmethod
    def check_type(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_SUSPICIOUS_TYPES, "suspicious type")

    @field_validator("suspicious_value")
    @classmethod
    def check_value(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Suspicious value must be at least 2 characters long.")
        return cleaned

    @field_validator("verification_status")
    @classmethod
    def check_v_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_VERIFICATION_STATUSES, "verification status")

    @field_validator("risk_level")
    @classmethod
    def check_risk(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_RISK_LEVELS, "risk level")

    @field_validator("current_status")
    @classmethod
    def check_c_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_enum(v, ALLOWED_CURRENT_STATUSES, "current status")
