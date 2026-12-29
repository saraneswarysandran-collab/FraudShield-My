
from datetime import date
from decimal import Decimal
from typing import Optional

from pydantic import BaseModel, Field


class FraudReportCreate(BaseModel):
    user_id: int
    fraud_type_id: int
    staff_id: Optional[int] = None

    report_title: str = Field(
        ...,
        min_length=1,
        max_length=255
    )

    incident_description: Optional[str] = None
    incident_date: Optional[date] = None

    loss_amount: Decimal = Field(
        default=Decimal("0.00"),
        ge=0
    )

    report_status: str = "Pending"


class FraudReportUpdate(BaseModel):
    user_id: int
    fraud_type_id: int
    staff_id: Optional[int] = None

    report_title: str = Field(
        ...,
        min_length=1,
        max_length=255
    )

    incident_description: Optional[str] = None
    incident_date: Optional[date] = None

    loss_amount: Decimal = Field(
        default=Decimal("0.00"),
        ge=0
    )

    report_status: str = "Pending"
