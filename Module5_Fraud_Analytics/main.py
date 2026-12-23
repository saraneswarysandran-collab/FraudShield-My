from fastapi import FastAPI, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pathlib import Path
from collections import Counter

from backend.routers.analytics import router as analytics_router
from backend.routers.reports import router as reports_router
from backend.routers.analytics_generation import router as generation_router
from backend.services.report_service import (
    get_fraud_reports,
    get_category_statistics as get_live_category_statistics
)
from backend.services.analytics_service import (
    get_notifications,
    get_notification_summary,
    mark_notification_read
)

# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="FraudShieldMY - Fraud Analytics & Alert Management",
    description="Module 5: Fraud Analytics and Alert Management API",
    version="1.0.0"
)

app.include_router(analytics_router)
app.include_router(reports_router)
app.include_router(generation_router)

app.mount(
    "/static",
    StaticFiles(directory=str(BASE_DIR / "static")),
    name="static"
)

templates = Jinja2Templates(
    directory=str(BASE_DIR / "frontend" / "templates")
)


# ==========================================
# SAMPLE FRAUD REPORT DATA
# Demonstration only - not connected to DB
# ==========================================

fraud_reports = [
    {
        "report_id": "FR001",
        "category": "Online Shopping Scam",
        "date_reported": "2026-12-10",
        "status": "Verified"
    },
    {
        "report_id": "FR002",
        "category": "Job Scam",
        "date_reported": "2026-12-11",
        "status": "Pending"
    },
    {
        "report_id": "FR003",
        "category": "Investment Scam",
        "date_reported": "2026-12-11",
        "status": "Verified"
    },
    {
        "report_id": "FR004",
        "category": "Online Shopping Scam",
        "date_reported": "2026-12-12",
        "status": "Pending"
    },
    {
        "report_id": "FR005",
        "category": "Phishing Scam",
        "date_reported": "2026-12-13",
        "status": "Verified"
    },
    {
        "report_id": "FR006",
        "category": "Job Scam",
        "date_reported": "2026-12-14",
        "status": "Pending"
    },
    {
        "report_id": "FR007",
        "category": "Online Shopping Scam",
        "date_reported": "2026-12-15",
        "status": "Verified"
    }
]


# ==========================================
# SAMPLE FRAUD ALERT DATA
# Demonstration only - not connected to DB
# ==========================================

fraud_alerts = [
    {
        "alert_id": "AL001",
        "description": "Multiple reports involving a suspicious online shopping account.",
        "severity": "High",
        "date_created": "2026-12-10",
        "status": "Unread"
    },
    {
        "alert_id": "AL002",
        "description": "Several job scam reports linked to similar recruitment messages.",
        "severity": "Medium",
        "date_created": "2026-12-11",
        "status": "Unread"
    },
    {
        "alert_id": "AL003",
        "description": "Suspicious investment promotion reported by multiple users.",
        "severity": "High",
        "date_created": "2026-12-12",
        "status": "Read"
    },
    {
        "alert_id": "AL004",
        "description": "Potential phishing website reported for investigation.",
        "severity": "Low",
        "date_created": "2026-12-13",
        "status": "Resolved"
    }
]


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def get_status_class(status):
    return status.lower().replace(" ", "-")


def get_severity_class(severity):
    return severity.lower()


def get_category_statistics():
    category_counts = Counter(
        report["category"] for report in fraud_reports
    )

    total = len(fraud_reports)

    analysis = []

    for category, count in category_counts.most_common():

        percentage = round((count / total) * 100, 1) if total else 0

        if percentage >= 40:
            status = "High"
        elif percentage >= 20:
            status = "Medium"
        else:
            status = "Low"

        analysis.append({
            "category": category,
            "total": count,
            "percentage": percentage,
            "status": status,
            "status_class": get_severity_class(status)
        })

    return analysis


# ==========================================
# HOME PAGE
# ==========================================

@app.get("/")
async def home():
    return RedirectResponse(
        url="/analytics",
        status_code=303
    )


# ==========================================
# FRAUD ANALYTICS DASHBOARD
# ==========================================

@app.get("/analytics")
def analytics(request: Request):

    # Retrieve actual fraud reports from MySQL
    reports = get_fraud_reports()

    # Calculate total reports
    total_reports = len(reports)

    # Calculate report statuses
    status_counts = Counter(
        (report["report_status"] or "Unknown").strip().title()
        for report in reports
    )

    pending_reports = status_counts.get("Pending", 0)
    verified_reports = status_counts.get("Verified", 0)

    # Calculate fraud categories
    category_counts = Counter(
        report["type_name"] for report in reports
    )

    most_reported_scam = (
        category_counts.most_common(1)[0][0]
        if category_counts else "N/A"
    )

    # Retrieve five latest reports by report ID
    recent_reports = []

    for report in reports[:5]:

        status = (
            report["report_status"] or "Unknown"
        ).strip().title()

        recent_reports.append({
            "report_id": report["report_id"],
            "category": report["type_name"],
            "date_reported": (
                report["incident_date"].strftime("%Y-%m-%d")
                if report["incident_date"] else "N/A"
            ),
            "status": status,
            "status_class": get_status_class(status)
        })

    # Display dashboard
    return templates.TemplateResponse(
        request=request,
        name="analytics.html",
        context={
            "total_reports": total_reports,
            "pending_reports": pending_reports,
            "verified_reports": verified_reports,
            "most_reported_scam": most_reported_scam,
            "recent_reports": recent_reports,
            "category_labels": list(category_counts.keys()),
            "category_values": list(category_counts.values()),
            "status_labels": list(status_counts.keys()),
            "status_values": list(status_counts.values())
        }
    )


# ==========================================
# FRAUD CATEGORY ANALYSIS
# ==========================================

@app.get("/fraud-analysis")
def fraud_analysis(request: Request):

    # Retrieve actual category statistics from MySQL
    statistics = get_live_category_statistics()

    # Calculate total categories and reports
    total_categories = len(statistics)

    total_analysed = sum(
        row["total_reports"] for row in statistics
    )

    # Identify the highest reported category
    top_category = (
        max(
            statistics,
            key=lambda row: row["total_reports"]
        )["type_name"]
        if total_analysed > 0 else "N/A"
    )

    category_analysis = []

    for row in statistics:

        total = row["total_reports"]

        # Calculate percentage
        percentage = (
            round(total / total_analysed * 100, 2)
            if total_analysed > 0 else 0
        )

        # Classify reporting frequency
        if total == 0:
            status = "No Reports"
            status_class = "verified"

        elif percentage >= 50:
            status = "High Frequency"
            status_class = "pending"

        elif percentage >= 20:
            status = "Moderate Frequency"
            status_class = "pending"

        else:
            status = "Low Frequency"
            status_class = "verified"

        category_analysis.append({
            "category": row["type_name"],
            "total": total,
            "percentage": percentage,
            "status": status,
            "status_class": status_class
        })

    return templates.TemplateResponse(
        request=request,
        name="fraud_analysis.html",
        context={
            "total_categories": total_categories,
            "top_category": top_category,
            "total_analysed": total_analysed,
            "category_analysis": category_analysis,
            "analysis_labels": [
                row["type_name"] for row in statistics
            ],
            "analysis_values": [
                row["total_reports"] for row in statistics
            ]
        }
    )


# ==========================================
# ALERT MANAGEMENT
# ==========================================

# ==========================================
# ALERT MANAGEMENT
# ==========================================

@app.get("/notifications")
def notifications(
    request: Request,
    search: str = "",
    notif_type: str = "",
    status: str = ""
):
    records = get_notifications()
    summary = get_notification_summary()

    notification_types = sorted({
        row["notif_type"] for row in records
    })

    filtered_alerts = []

    for row in records:

        if row["notification_status"] == "Resolved":
            display_status = "Resolved"
            status_class = "green"

        elif row["is_read"]:
            display_status = "Read"
            status_class = "blue"

        else:
            display_status = "Unread"
            status_class = "orange"

        keyword = search.strip().lower()

        matches_search = (
            not keyword
            or keyword in row["message"].lower()
            or keyword in str(row["notif_id"])
            or keyword in str(row["reportid"])
        )

        matches_type = (
            not notif_type
            or row["notif_type"] == notif_type
        )

        matches_status = (
            not status
            or display_status == status
        )

        if matches_search and matches_type and matches_status:

            filtered_alerts.append({
                "alert_id": row["notif_id"],
                "report_id": row["reportid"],
                "description": row["message"],
                "notif_type": row["notif_type"],
                "date_created": row["created_at"].strftime(
                    "%d %b %Y, %H:%M"
                ),
                "status": display_status,
                "status_class": status_class
            })

    return templates.TemplateResponse(
        request=request,
        name="notifications.html",
        context={
            "total_alerts": summary["total_notifications"],
            "unread_alerts": summary["unread_notifications"],
            "resolved_alerts": summary["resolved_notifications"],
            "alerts": filtered_alerts,
            "notification_types": notification_types,
            "search": search,
            "notif_type": notif_type,
            "status": status
        }
    )


# ==========================================
# MARK NOTIFICATION AS READ
# ==========================================

@app.post("/notifications/{alert_id}/read")
def read_alert(alert_id: int):

    mark_notification_read(alert_id)

    return RedirectResponse(
        url="/notifications",
        status_code=303
    )


# ==========================================
# API HEALTH CHECK
# ==========================================

@app.get("/health")
async def health_check():

    return {
        "status": "online",
        "module": "Module 5 - Fraud Analytics & Alert Management",
        "database": "Sample data only - PostgreSQL integration pending"
    }