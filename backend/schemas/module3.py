from datetime import date
from pydantic import BaseModel, Field
from typing import Optional


# ==========================================
# FRAUD CASE SCHEMAS
# ==========================================

class FraudCaseCreate(BaseModel):
    ReportID: int = Field(..., gt=0)
    InvestigatorID: int = Field(..., gt=0)
    caseTitle: str = Field(..., min_length=1)
    caseDescription: Optional[str] = None
    caseStatus: str = "Open"
    investigationStartDate: Optional[date] = None
    investigationEndDate: Optional[date] = None


class FraudCaseUpdate(BaseModel):
    ReportID: int = Field(..., gt=0)
    InvestigatorID: int = Field(..., gt=0)
    caseTitle: str = Field(..., min_length=1)
    caseDescription: Optional[str] = None
    caseStatus: str
    investigationStartDate: Optional[date] = None
    investigationEndDate: Optional[date] = None


# ==========================================
# INVESTIGATOR SCHEMAS
# ==========================================

class InvestigatorCreate(BaseModel):
    investigatorName: str = Field(..., min_length=1)
    email: str = Field(..., min_length=1)
    position: str = Field(..., min_length=1)


class InvestigatorUpdate(BaseModel):
    investigatorName: str = Field(..., min_length=1)
    email: str = Field(..., min_length=1)
    position: str = Field(..., min_length=1)


# ==========================================
# INVESTIGATION PROGRESS SCHEMAS
# ==========================================

class InvestigationProgressCreate(BaseModel):
    CaseID: int = Field(..., gt=0)
    progressDescription: str = Field(..., min_length=1)
    progressDate: date
    progressStatus: str = "Pending"


class InvestigationProgressUpdate(BaseModel):
    CaseID: int = Field(..., gt=0)
    progressDescription: str = Field(..., min_length=1)
    progressDate: date
    progressStatus: str = Field(..., min_length=1)