from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from backend.routers.investigations import router as investigations_router
from backend.services import investigations_service as service

# =====================================
# PROJECT CONFIGURATION
# =====================================

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="FraudShieldMY - Case Management Module",
    description="Module 3: Case and Investigation Management"
)

app.include_router(investigations_router)

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

templates = Jinja2Templates(
    directory=BASE_DIR / "frontend" / "templates"
)


# =====================================
# TEMPORARY DEMONSTRATION DATA
# =====================================

sample_cases = [
    {
        "CASE_ID": "FC001",
        "CASE_TITLE": "Online Shopping Fraud Investigation",
        "REPORT_ID": "FR001",
        "DATE_OPENED": "16/12/2026",
        "INVESTIGATOR": "Investigator A",
        "INVESTIGATOR_ID": "INV001",
        "DEPARTMENT": "Fraud Investigation",
        "ASSIGNMENT_DATE": "17/12/2026",
        "STATUS": "Under Investigation",
        "PRIORITY": "High",
        "LAST_UPDATED": "17/12/2026",
        "DESCRIPTION": "Investigation into an online shopping scam involving payment for goods that were never delivered.",
        "PROGRESS": "In Progress",
        "LATEST_UPDATE": "Initial evidence review completed."
    },
    {
        "CASE_ID": "FC002",
        "CASE_TITLE": "Suspicious Job Recruitment Scheme",
        "REPORT_ID": "FR002",
        "DATE_OPENED": "15/12/2026",
        "INVESTIGATOR": "Investigator B",
        "INVESTIGATOR_ID": "INV002",
        "DEPARTMENT": "Fraud Investigation",
        "ASSIGNMENT_DATE": "16/12/2026",
        "STATUS": "Open",
        "PRIORITY": "Normal",
        "LAST_UPDATED": "16/12/2026",
        "DESCRIPTION": "Investigation into a suspected job recruitment scam requesting registration payments.",
        "PROGRESS": "Not Started",
        "LATEST_UPDATE": "Case awaiting investigator review."
    },
    {
        "CASE_ID": "FC003",
        "CASE_TITLE": "Online Investment Fraud",
        "REPORT_ID": "FR003",
        "DATE_OPENED": "12/12/2026",
        "INVESTIGATOR": "Investigator C",
        "INVESTIGATOR_ID": "INV003",
        "DEPARTMENT": "Fraud Investigation",
        "ASSIGNMENT_DATE": "13/12/2026",
        "STATUS": "Closed",
        "PRIORITY": "High",
        "LAST_UPDATED": "16/12/2026",
        "DESCRIPTION": "Investigation into a fraudulent investment opportunity.",
        "PROGRESS": "Completed",
        "LATEST_UPDATE": "Investigation completed and case closed."
    }
]


sample_activities = [
    {
        "ACTIVITY_ID": "IA001",
        "CASE_ID": "FC001",
        "ACTIVITY_DESCRIPTION": "Initial evidence review",
        "INVESTIGATOR": "Investigator A",
        "ACTIVITY_DATE": "16/12/2026",
        "STATUS": "Completed"
    },
    {
        "ACTIVITY_ID": "IA002",
        "CASE_ID": "FC001",
        "ACTIVITY_DESCRIPTION": "Contacted reporting user",
        "INVESTIGATOR": "Investigator A",
        "ACTIVITY_DATE": "17/12/2026",
        "STATUS": "In Progress"
    },
    {
        "ACTIVITY_ID": "IA003",
        "CASE_ID": "FC002",
        "ACTIVITY_DESCRIPTION": "Review suspicious recruitment details",
        "INVESTIGATOR": "Investigator B",
        "ACTIVITY_DATE": "16/12/2026",
        "STATUS": "Pending"
    },
    {
        "ACTIVITY_ID": "IA004",
        "CASE_ID": "FC003",
        "ACTIVITY_DESCRIPTION": "Final investigation report completed",
        "INVESTIGATOR": "Investigator C",
        "ACTIVITY_DATE": "16/12/2026",
        "STATUS": "Completed"
    }
]


# =====================================
# HOME PAGE
# =====================================

@app.get("/")
async def home():
    return {
        "message": "FraudShieldMY Module 3 Preview is running."
    }


# =====================================
# FRAUD CASES PAGE
# =====================================

@app.get("/cases")
async def cases(request: Request):

    try:
        db_cases = service.get_all_cases()

        cases = []

        for case in db_cases:
            cases.append({
                "CASE_ID": case.get("CaseID"),
                "CASE_TITLE": case.get("caseTitle"),
                "REPORT_ID": case.get("ReportID"),
                "DATE_OPENED": str(case.get("investigationStartDate") or "-"),
                "INVESTIGATOR": case.get("investigatorName") or "Unassigned",
                "STATUS": case.get("caseStatus") or "Unknown"
            })

        return templates.TemplateResponse(
            request=request,
            name="cases.html",
            context={
                "cases": cases,
                "total_cases": len(cases),
                "open_cases": sum(1 for c in cases if c["STATUS"] == "Open"),
                "investigating_cases": sum(
                    1 for c in cases
                    if c["STATUS"] == "Under Investigation"
                ),
                "closed_cases": sum(1 for c in cases if c["STATUS"] == "Closed")
            }
        )

    except Exception as error:
        print("ERROR IN /cases:", repr(error))
        raise

# =====================================
# CREATE NEW CASE PAGE
# =====================================

@app.get("/cases/new")
async def new_case(request: Request):

    return templates.TemplateResponse(
        request=request,
        name="new_case.html",
        context={
            "request": request
        }
    )

# =====================================
# CASE DETAILS PAGE
# =====================================

@app.get("/cases/{case_id}")
async def case_details(request: Request, case_id: int):

    db_case = service.get_case_by_id(case_id)

    if db_case is None:
        return {"error": "Case not found"}

    case = {
        **db_case,
        "CASE_ID": db_case["CaseID"],
        "CASE_TITLE": db_case["caseTitle"],
        "REPORT_ID": db_case["ReportID"],
        "DATE_OPENED": db_case["investigationStartDate"],
        "INVESTIGATOR": db_case["investigatorName"],
        "STATUS": db_case["caseStatus"],
        "DESCRIPTION": db_case["caseDescription"]
    }

    return templates.TemplateResponse(
        request=request,
        name="case_details.html",
        context={
            "case": case
        }
    )

# =====================================
# INVESTIGATION PROGRESS PAGE
# =====================================

@app.get("/investigation-progress")
async def investigation_progress(request: Request):

    db_progress = service.get_all_progress()

    activities = []

    for item in db_progress:
        activity_date = item.get("progressDate")

        if activity_date:
            activity_date = activity_date.strftime("%d/%m/%Y")
        else:
            activity_date = "-"

        activities.append({
            "ACTIVITY_ID": item.get("ProgressID"),
            "CASE_ID": item.get("CaseID"),
            "ACTIVITY_DESCRIPTION": item.get("progressDescription"),
            "INVESTIGATOR": item.get("investigatorName") or "Unassigned",
            "ACTIVITY_DATE": activity_date,
            "STATUS": item.get("progressStatus")
        })

    return templates.TemplateResponse(
        request=request,
        name="investigation_progress.html",
        context={
            "activities": activities,
            "total_activities": len(activities),
            "ongoing_activities": sum(
                1 for a in activities
                if a["STATUS"] == "In Progress"
            ),
            "completed_activities": sum(
                1 for a in activities
                if a["STATUS"] == "Completed"
            ),
            "pending_activities": sum(
                1 for a in activities
                if a["STATUS"] == "Pending"
            )
        }
    )