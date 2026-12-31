from datetime import date
from decimal import Decimal
from typing import Optional

from pydantic import BaseModel, Field, field_validator

ALLOWED_REPORT_STATUSES = (
    "Pending",
    "In Review",
    "Verified",
    "Rejected",
    "Resolved",
)


def _normalize_report_status(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    mapping = {s.lower(): s for s in ALLOWED_REPORT_STATUSES}
    matched = mapping.get(cleaned.lower())
    if not matched:
        raise ValueError(
            f"Invalid report status. Allowed values: {', '.join(ALLOWED_REPORT_STATUSES)}."
        )
    return matched


class FraudTypeCreateRequest(BaseModel):
    type_name: str = Field(..., min_length=2, max_length=100)
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("type_name")
    @classmethod
    def check_type_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Category name must be at least 2 characters long.")
        return cleaned

    @field_validator("description")
    @classmethod
    def strip_desc(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class FraudTypeUpdateRequest(BaseModel):
    type_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("type_name")
    @classmethod
    def check_type_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Category name must be at least 2 characters long.")
        return cleaned

    @field_validator("description")
    @classmethod
    def strip_desc(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class FraudReportCreateRequest(BaseModel):
    fraud_type_id: int = Field(..., ge=1)
    report_title: str = Field(..., min_length=3, max_length=255)
    incident_description: Optional[str] = Field(default=None, max_length=2000)
    incident_date: Optional[date] = None
    loss_amount: Decimal = Field(default=Decimal("0.00"), ge=0, max_digits=12, decimal_places=2)
    staff_id: Optional[int] = Field(default=None, ge=1)
    # Note: server overrides user_id and report_status for public USER accounts
    user_id: Optional[int] = Field(default=None, ge=1)
    report_status: str = Field(default="Pending", max_length=30)
    # Extra nullable columns present on live MySQL fraud_report schema
    request_type: Optional[str] = Field(default=None, max_length=50)
    suspicious_type: Optional[str] = Field(default=None, max_length=50)
    suspicious_value: Optional[str] = Field(default=None, max_length=255)

    @field_validator("report_title")
    @classmethod
    def check_title(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 3:
            raise ValueError("Report title must be at least 3 characters long.")
        return cleaned

    @field_validator("incident_description")
    @classmethod
    def strip_desc(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None

    @field_validator("incident_date")
    @classmethod
    def check_not_far_future(cls, v: Optional[date]) -> Optional[date]:
        if v is not None and v > date.today():
            raise ValueError("Incident date cannot be in the future.")
        return v

    @field_validator("report_status")
    @classmethod
    def check_status(cls, v: str) -> str:
        return _normalize_report_status(v) or "Pending"


class FraudReportUpdateRequest(BaseModel):
    fraud_type_id: Optional[int] = Field(default=None, ge=1)
    staff_id: Optional[int] = Field(default=None, ge=1)
    report_title: Optional[str] = Field(default=None, min_length=3, max_length=255)
    incident_description: Optional[str] = Field(default=None, max_length=2000)
    incident_date: Optional[date] = None
    loss_amount: Optional[Decimal] = Field(default=None, ge=0, max_digits=12, decimal_places=2)
    report_status: Optional[str] = Field(default=None, max_length=30)
    request_type: Optional[str] = Field(default=None, max_length=50)
    suspicious_type: Optional[str] = Field(default=None, max_length=50)
    suspicious_value: Optional[str] = Field(default=None, max_length=255)

    @field_validator("report_title")
    @classmethod
    def check_title(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 3:
            raise ValueError("Report title must be at least 3 characters long.")
        return cleaned

    @field_validator("incident_description")
    @classmethod
    def strip_desc(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None

    @field_validator("incident_date")
    @classmethod
    def check_not_far_future(cls, v: Optional[date]) -> Optional[date]:
        if v is not None and v > date.today():
            raise ValueError("Incident date cannot be in the future.")
        return v

    @field_validator("report_status")
    @classmethod
    def check_status(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_report_status(v)


class FraudReportStatusRequest(BaseModel):
    report_status: str = Field(..., max_length=30)

    @field_validator("report_status")
    @classmethod
    def check_status(cls, v: str) -> str:
        result = _normalize_report_status(v)
        if not result:
            raise ValueError("Report status is required.")
        return result
