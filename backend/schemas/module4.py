from datetime import date
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class EvidenceTypeCreateRequest(BaseModel):
    type_name: str = Field(..., min_length=2, max_length=100)
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("type_name")
    @classmethod
    def check_type_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Evidence type name must be at least 2 characters long.")
        return cleaned

    @field_validator("description")
    @classmethod
    def strip_description(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class EvidenceTypeUpdateRequest(BaseModel):
    type_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("type_name")
    @classmethod
    def check_type_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Evidence type name must be at least 2 characters long.")
        return cleaned

    @field_validator("description")
    @classmethod
    def strip_description(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class EvidenceCreateRequest(BaseModel):
    evidence_type_id: int = Field(..., ge=1)
    report_id: int = Field(..., ge=1)
    evidence_name: str = Field(..., min_length=2, max_length=200)
    evidence_description: Optional[str] = Field(default=None, max_length=1000)
    evidence_date: Optional[date] = None

    @field_validator("evidence_name")
    @classmethod
    def check_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Evidence name must be at least 2 characters long.")
        return cleaned

    @field_validator("evidence_description")
    @classmethod
    def strip_description(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class EvidenceUpdateRequest(BaseModel):
    evidence_type_id: Optional[int] = Field(default=None, ge=1)
    report_id: Optional[int] = Field(default=None, ge=1)
    evidence_name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    evidence_description: Optional[str] = Field(default=None, max_length=1000)
    evidence_date: Optional[date] = None

    @field_validator("evidence_name")
    @classmethod
    def check_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Evidence name must be at least 2 characters long.")
        return cleaned

    @field_validator("evidence_description")
    @classmethod
    def strip_description(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None
