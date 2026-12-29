
from fastapi import APIRouter, HTTPException, status

from backend.schemas.fraud_reports_schema import (
    FraudReportCreate,
    FraudReportUpdate
)

from backend.services import fraud_reports_service


router = APIRouter(
    prefix="/fraud-reports",
    tags=["Fraud Incident Reporting"]
)


# GET - View all fraud reports
@router.get("/")
def get_all_fraud_reports():
    return {
        "fraud_reports": fraud_reports_service.get_all_reports()
    }


# GET - View report by ID
@router.get("/{report_id}")
def get_fraud_report(report_id: int):
    report = fraud_reports_service.get_report_by_id(report_id)

    if not report:
        raise HTTPException(
            status_code=404,
            detail="Fraud report not found"
        )

    return report


# POST - Submit new fraud report
@router.post("/", status_code=status.HTTP_201_CREATED)
def create_fraud_report(data: FraudReportCreate):
    try:
        report_id = fraud_reports_service.create_report(data)

        return {
            "message": "Fraud report created successfully",
            "report_id": report_id
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# PUT - Update fraud report
@router.put("/{report_id}")
def update_fraud_report(
    report_id: int,
    data: FraudReportUpdate
):
    try:
        affected = fraud_reports_service.update_report(
            report_id,
            data
        )

        if affected == 0:
            report = fraud_reports_service.get_report_by_id(report_id)

            if not report:
                raise HTTPException(
                    status_code=404,
                    detail="Fraud report not found"
                )

        return {
            "message": "Fraud report updated successfully"
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# DELETE - Delete fraud report
@router.delete("/{report_id}")
def delete_fraud_report(report_id: int):
    try:
        affected = fraud_reports_service.delete_report(report_id)

        if affected == 0:
            raise HTTPException(
                status_code=404,
                detail="Fraud report not found"
            )

        return {
            "message": "Fraud report deleted successfully"
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
