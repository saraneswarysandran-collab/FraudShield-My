
from fastapi import APIRouter, Query

from backend.services.analytics_generation_service import (
    generate_monthly_analytics,
    generate_yearly_analytics
)

router = APIRouter(
    prefix="/api/analytics/generate",
    tags=["Analytics Generation"]
)


@router.post("/monthly")
def generate_monthly(
    year: int = Query(..., ge=2000, le=2100),
    month: int = Query(..., ge=1, le=12)
):
    return generate_monthly_analytics(year, month)


@router.post("/yearly")
def generate_yearly(
    year: int = Query(..., ge=2000, le=2100)
):
    return generate_yearly_analytics(year)
