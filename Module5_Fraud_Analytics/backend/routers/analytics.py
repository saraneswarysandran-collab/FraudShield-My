
from datetime import date
from typing import Literal, Optional

import os
import secrets

from dotenv import load_dotenv

from fastapi import (
    APIRouter,
    HTTPException,
    Response,
    Header,
    Depends
)

from backend.services import analytics_service as service
from backend.services.report_service import validate_report_id
from mysql.connector import Error as MySQLError

from backend.schemas.analytics_schema import (
    NotificationCreate,
    NotificationResponse,
    NotificationSummary,
    AnalyticsResponse,
    AnalyticsSummary,
    NeutralizedResponse
)


router = APIRouter(
    prefix="/api",
    tags=["Module 5 - Fraud Analytics"]
)

load_dotenv()


def verify_api_key(
    x_api_key: Optional[str] = Header(default=None)
):
    expected_key = os.getenv("MODULE5_API_KEY")

    if not expected_key:
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured"
        )

    if not x_api_key or not secrets.compare_digest(
        x_api_key.encode("utf-8"),
        expected_key.encode("utf-8")
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key"
        )


# ==========================================
# 1. NOTIFICATION ENDPOINTS
# ==========================================
@router.post(
    "/notifications",
    response_model=NotificationResponse,
    status_code=201,
    dependencies=[Depends(verify_api_key)],
    responses={
        200: {
            "model": NotificationResponse,
            "description": "Existing notification returned"
        },
        401: {
            "description": "Invalid or missing API key"
        }
    }
)
def create_notification(
    data: NotificationCreate,
    response: Response
):

    # Validate report ID from Module 2 (MySQL)
    try:
        report_exists = validate_report_id(data.reportid)

    except MySQLError:
        raise HTTPException(
            status_code=503,
            detail="Module 2 database is unavailable"
        )

    if not report_exists:
        raise HTTPException(
            status_code=404,
            detail="Fraud report not found"
        )

    # Create or retrieve notification
    result, created = service.create_notification(data)

    if result is None:
        raise HTTPException(
            status_code=409,
            detail="Notification could not be retrieved"
        )

    if not created:
        response.status_code = 200

    return result

@router.get(
    "/notifications",
    response_model=list[NotificationResponse]
)
def get_notifications(
    search: Optional[str] = None,
    status: Optional[
        Literal["Active", "Resolved"]
    ] = None,
    is_read: Optional[bool] = None,
    notif_type: Optional[str] = None
):
    return service.get_notifications(
        search=search,
        status=status,
        is_read=is_read,
        notif_type=notif_type
    )


@router.get(
    "/notifications/summary",
    response_model=NotificationSummary
)
def get_notification_summary():
    return service.get_notification_summary()


@router.get(
    "/notifications/{notif_id}",
    response_model=NotificationResponse
)
def get_notification(notif_id: int):
    result = service.get_notification(notif_id)

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Notification not found"
        )

    return result

# ==========================================
# 2. FRAUD ANALYTICS ENDPOINTS
# ==========================================

@router.get(
    "/analytics",
    response_model=list[AnalyticsResponse]
)
def get_analytics(
    period_type: Literal[
        "Monthly", "Yearly"
    ] = "Monthly",
    period_start: Optional[date] = None,
    period_end: Optional[date] = None
):
    if (
        period_start and period_end
        and period_end <= period_start
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid reporting period"
        )

    return service.get_analytics(
        period_type,
        period_start,
        period_end
    )


@router.get(
    "/analytics/summary",
    response_model=AnalyticsSummary
)
def get_analytics_summary(
    period_type: Literal["Monthly", "Yearly"],
    period_start: date,
    period_end: date
):
    if period_end <= period_start:
        raise HTTPException(
            status_code=400,
            detail="Invalid reporting period"
        )

    return service.get_analytics_summary(
        period_type,
        period_start,
        period_end
    )


@router.get("/analytics/categories")
def get_category_analysis(
    period_type: Literal["Monthly", "Yearly"],
    period_start: date,
    period_end: date
):
    if period_end <= period_start:
        raise HTTPException(
            status_code=400,
            detail="Invalid reporting period"
        )

    return service.get_category_analysis(
        period_type,
        period_start,
        period_end
    )


# ==========================================
# 3. NEUTRALIZED ENDPOINTS
# ==========================================

@router.get("/neutralized")
def get_neutralized_records():
    return service.get_neutralized_records()


@router.get(
    "/neutralized/{neutralizedid}",
    response_model=NeutralizedResponse
)
def get_neutralized_record(neutralizedid: int):
    result = service.get_neutralized_record(
        neutralizedid
    )

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Neutralized record not found"
        )

    return result
