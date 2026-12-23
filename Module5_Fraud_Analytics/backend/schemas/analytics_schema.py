
from datetime import date, datetime
from decimal import Decimal
from typing import Literal, Optional

from pydantic import BaseModel, Field


# ==========================================
# FRAUD NOTIFICATION SCHEMAS
# ==========================================

class NotificationCreate(BaseModel):
    staffid: Optional[int] = Field(default=None, gt=0)
    reportid: int = Field(gt=0)
    notif_type: str = Field(min_length=1, max_length=50)
    message: str = Field(min_length=1)


class NotificationUpdate(BaseModel):
    staffid: Optional[int] = Field(default=None, gt=0)
    notif_type: Optional[str] = Field(
        default=None,
        min_length=1,
        max_length=50
    )
    message: Optional[str] = Field(
        default=None,
        min_length=1
    )


class NotificationResponse(BaseModel):
    notif_id: int
    staffid: Optional[int] = None
    reportid: int
    notif_type: str
    message: str
    is_read: bool
    created_at: datetime
    notification_status: Literal["Active", "Resolved"]
    resolved_at: Optional[datetime] = None


class NotificationSummary(BaseModel):
    total_notifications: int
    unread_notifications: int
    read_notifications: int
    active_notifications: int
    resolved_notifications: int


# ==========================================
# FRAUD ANALYTICS SCHEMAS
# ==========================================

class AnalyticsResponse(BaseModel):
    analyze_id: int
    fraudtypeid: int
    total_report: int
    total_loss_amount: Decimal
    total_suspicious: int
    total_neutralized: int
    period_type: Literal["Monthly", "Yearly"]
    period_start: date
    period_end: date
    generated_at: datetime


class AnalyticsSummary(BaseModel):
    total_report: int
    total_loss_amount: Decimal
    total_suspicious: int
    total_neutralized: int


# ==========================================
# NEUTRALIZED SCHEMAS
# ==========================================


class NeutralizedResponse(BaseModel):
    neutralizedid: int
    notif_id: int
    suspiciousid: int
    caseid: Optional[int] = None
    action_taken: str
    staffid: int
    neutralized_date: datetime
    public_noted: Optional[str] = None



# ==========================================
# GENERAL API RESPONSE
# ==========================================

class MessageResponse(BaseModel):
    message: str
