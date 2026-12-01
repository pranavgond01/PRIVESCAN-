"""End-to-end tests for sample_startup_repo, PDF/JSON export, and FastAPI endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient

from dpdp_scanner.orchestrator import run_full_scan
from dpdp_scanner.report_generator import generate_json_report, generate_pdf_report
from dpdp_scanner.server import app

SAMPLE_REPO = Path(__file__).resolve().parent.parent / "sample_startup_repo"


def test_sample_startup_repo_full_scan_and_reports(tmp_path: Path):
    report = run_full_scan(SAMPLE_REPO)
    s = report.summary()
    assert s["files_scanned"] >= 3
    assert s["databases_scanned"] == 1
    assert s["logs_scanned"] == 1
    assert s["total_pii_findings"] >= 6
    assert s["total_leak_findings"] >= 4
    assert s["consent_gaps_failed"] >= 3
    assert s["retention_gaps_failed"] >= 2
    assert len(report.data_flow.paths) >= 1
    assert report.compliance_score < 60

    json_path = tmp_path / "out.json"
    pdf_path = tmp_path / "out.pdf"
    json_str = generate_json_report(report, json_path)
    pdf_bytes = generate_pdf_report(report, pdf_path)

    assert json_path.exists() and "AADHAAR" in json_str
    assert pdf_path.exists() and pdf_bytes.startswith(b"%PDF-")


def test_fastapi_endpoints():
    client = TestClient(app)

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_ui = client.get("/")
    assert r_ui.status_code == 200
    assert "DPDP Compliance" in r_ui.text

    r_demo = client.get("/api/scan/demo")
    assert r_demo.status_code == 200
    body = r_demo.json()
    assert "summary" in body
    assert body["summary"]["total_leak_findings"] >= 4

    r_pdf = client.get("/api/report/pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF-")

    r_json = client.get("/api/report/json")
    assert r_json.status_code == 200
    assert "compliance_score" in r_json.text
