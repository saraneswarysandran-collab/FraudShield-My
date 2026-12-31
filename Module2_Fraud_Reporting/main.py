
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from backend.routers import fraud_reports, fraud_types


# PROJECT DIRECTORY
BASE_DIR = Path(__file__).resolve().parent


# FASTAPI APPLICATION
app = FastAPI(
    title="FraudShieldMY - Module 2",
    description="Fraud Incident Reporting Module",
    version="1.0.0"
)


# STATIC FILES
app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)


# HTML TEMPLATES
templates = Jinja2Templates(
    directory=BASE_DIR / "frontend" / "templates"
)


# HOME PAGE
@app.get("/", include_in_schema=False)
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={}
    )


# FRAUD REPORT ROUTER
app.include_router(fraud_reports.router)
app.include_router(fraud_types.router)
