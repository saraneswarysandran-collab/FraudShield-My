from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

# =====================================
# PROJECT CONFIGURATION
# =====================================

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="FraudShieldMY - Case Management Module",
    description="Module 3: Case and Investigation Management"
)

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

    return templates.TemplateResponse(
        request=request,
        name="cases.html",
        context={
            "cases": sample_cases,
            "total_cases": len(sample_cases),
            "open_cases": sum(
                1 for case in sample_cases
                if case["STATUS"] == "Open"
            ),
            "investigating_cases": sum(
                1 for case in sample_cases
                if case["STATUS"] == "Under Investigation"
            ),
            "closed_cases": sum(
                1 for case in sample_cases
                if case["STATUS"] == "Closed"
            )
        }
    )


# =====================================
# CASE DETAILS PAGE
# =====================================

@app.get("/cases/{case_id}")
async def case_details(request: Request, case_id: str):

    case = next(
        (
            item for item in sample_cases
            if item["CASE_ID"] == case_id
        ),
        None
    )

    if case is None:
        return {"error": "Case not found"}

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

    return templates.TemplateResponse(
        request=request,
        name="investigation_progress.html",
        context={
            "activities": sample_activities,
            "total_activities": len(sample_activities),
            "ongoing_activities": sum(
                1 for activity in sample_activities
                if activity["STATUS"] == "In Progress"
            ),
            "completed_activities": sum(
                1 for activity in sample_activities
                if activity["STATUS"] == "Completed"
            ),
            "pending_activities": sum(
                1 for activity in sample_activities
                if activity["STATUS"] == "Pending"
            )
        }
    )