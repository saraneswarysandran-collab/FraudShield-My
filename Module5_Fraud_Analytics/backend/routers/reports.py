
from fastapi import APIRouter
from backend.services.report_service import (
    get_fraud_reports,
    get_fraud_types,
    get_report_summary,
    get_category_statistics,
    get_report_status_summary,
    get_monthly_trends
)

router = APIRouter(
    prefix="/api/reports",
    tags=["Fraud Reports"]
)


@router.get("")
def read_fraud_reports():
    return get_fraud_reports()


@router.get("/types")
def read_fraud_types():
    return get_fraud_types()


@router.get("/summary")
def read_report_summary():
    return get_report_summary()


@router.get("/categories")
def read_category_statistics():
    return get_category_statistics()


@router.get("/statuses")
def read_report_statuses():
    return get_report_status_summary()


@router.get("/monthly-trends")
def read_monthly_trends():
    return get_monthly_trends()
