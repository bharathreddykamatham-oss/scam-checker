import os

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from analyzers import analyze_url, analyze_text, analyze_app, detect_type, verdict_for
from database import save_report, get_reports
from domain_age import get_domain_age_days

app = FastAPI(title="Scam Checker")

# A secret word that only you know. It protects the list of reports.
# On your laptop it is empty, so the reports page stays locked.
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")


class Submission(BaseModel):
    content: str


class Report(BaseModel):
    content: str
    verdict: str


def add_age_check(url, result):
    age = get_domain_age_days(url)
    if age is None:
        return
    if age < 30:
        result["score"] = min(result["score"] + 40, 100)
        result["flags"].append("Website was registered only " + str(age) + " days ago (scam sites are usually brand new)")
    elif age < 180:
        result["score"] = min(result["score"] + 20, 100)
        result["flags"].append("Website is less than 6 months old (" + str(age) + " days)")


@app.post("/analyze")
def analyze(data: Submission):
    content = data.content.strip()
    if content == "":
        return {"error": "Please paste a link or message first."}

    kind = detect_type(content)

    if kind == "url":
        result = analyze_url(content)
        add_age_check(content, result)
    elif kind == "app":
        result = analyze_app(content)
        add_age_check(content, result)
    else:
        result = analyze_text(content)

    # NOTE: we no longer save what the user pasted on the server (privacy)
    return {
        "type": kind,
        "score": result["score"],
        "verdict": verdict_for(result["score"]),
        "flags": result["flags"],
    }


@app.post("/report")
def report(data: Report):
    save_report(data.content.strip(), data.verdict)
    return {"ok": True}


# Only visible if you add ?key=YOUR_SECRET to the address
@app.get("/reports")
def reports(key: str = ""):
    if ADMIN_KEY == "" or key != ADMIN_KEY:
        return {"error": "Access denied"}
    return get_reports()


app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def home():
    return FileResponse("static/index.html")