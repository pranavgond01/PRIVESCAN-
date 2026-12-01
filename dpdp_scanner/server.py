"""FastAPI backend and Web Dashboard server for DPDP Act Compliance Scanner."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel

from .github_scanner import GitHubScanError
from .models import ScanReport
from .orchestrator import run_full_scan, scan_target
from .report_generator import generate_json_report, generate_pdf_report

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_DEMO_PATH = BASE_DIR / "sample_startup_repo"

app = FastAPI(
    title="PRIVESCAN | Intelligent Data Privacy & PII Scanner",
    description="Intelligent Data Privacy, PII & DPDP Act 2023 Compliance Scanner",
    version="0.1.0",
)

# In-memory cache of last scan for quick PDF/JSON downloads
_LAST_SCAN_CACHE: dict[str, ScanReport] = {}


class ScanRequest(BaseModel):
    target_path: str | None = None


def _resolve_report_for_export(target_path: str | None) -> ScanReport:
    cached = _LAST_SCAN_CACHE.get("latest")
    if target_path:
        if cached and cached.target_path == target_path.strip():
            return cached
        try:
            report = scan_target(target_path)
        except (FileNotFoundError, GitHubScanError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _LAST_SCAN_CACHE["latest"] = report
        return report
    if cached:
        return cached
    report = run_full_scan(DEFAULT_DEMO_PATH)
    _LAST_SCAN_CACHE["latest"] = report
    return report


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "dpdp-compliance-scanner"}


@app.get("/")
def index() -> FileResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return FileResponse(index_file)


@app.post("/api/scan")
def run_scan(req: ScanRequest) -> JSONResponse:
    target: str | Path = req.target_path.strip() if req.target_path and req.target_path.strip() else DEFAULT_DEMO_PATH
    try:
        report = scan_target(target)
    except (FileNotFoundError, GitHubScanError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _LAST_SCAN_CACHE["latest"] = report
    return JSONResponse(content=report.to_dict())


@app.get("/api/scan/demo")
def scan_demo() -> JSONResponse:
    if not DEFAULT_DEMO_PATH.exists():
        raise HTTPException(status_code=404, detail="Demo repository not found")
    report = run_full_scan(DEFAULT_DEMO_PATH)
    _LAST_SCAN_CACHE["latest"] = report
    return JSONResponse(content=report.to_dict())


@app.get("/api/report/json")
def export_json(target_path: str | None = Query(default=None)) -> Response:
    report = _resolve_report_for_export(target_path)
    payload = generate_json_report(report)
    return Response(
        content=payload,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="dpdp_compliance_report.json"'},
    )


@app.get("/api/report/pdf")
def export_pdf(target_path: str | None = Query(default=None)) -> Response:
    report = _resolve_report_for_export(target_path)
    pdf_bytes = generate_pdf_report(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="dpdp_compliance_report.pdf"'},
    )
