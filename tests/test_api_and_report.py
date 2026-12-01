"""End-to-end tests for full scanning, PDF/JSON export, and FastAPI endpoints."""

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from dpdp_scanner.orchestrator import run_full_scan
from dpdp_scanner.report_generator import generate_json_report, generate_pdf_report
from dpdp_scanner.server import app
from dpdp_scanner.validators import verhoeff_generate_check_digit


def _create_sample_project(root: Path) -> Path:
    """Create a temporary synthetic project with code, DB, and log findings."""
    (root / "frontend").mkdir(parents=True, exist_ok=True)
    (root / "backend").mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(parents=True, exist_ok=True)
    (root / "db").mkdir(parents=True, exist_ok=True)

    aadhaar = "23456789012" + verhoeff_generate_check_digit("23456789012")

    (root / "frontend" / "register.html").write_text(
        '<form action="/api/register"><input name="aadhaar_number"><input name="email"></form>',
        encoding="utf-8",
    )
    (root / "backend" / "app.py").write_text(
        'def register_user(aadhaar_number, pan_number, mobile_no):\n'
        '    print("User Aadhaar:", aadhaar_number, pan_number)\n'
        '    analytics.track("kyc", {"phone": mobile_no})\n',
        encoding="utf-8",
    )
    (root / "logs" / "app.log").write_text(
        f"2026-12-01 INFO user=test@example.in mobile=+91 9876543210 aadhaar={aadhaar} pan=ABCPA1234F\n",
        encoding="utf-8",
    )
    conn = sqlite3.connect(root / "db" / "users.db")
    conn.execute("CREATE TABLE users (id INTEGER, email TEXT, aadhaar_number TEXT, is_deleted INTEGER)")
    conn.execute("INSERT INTO users VALUES (1, 'a@example.in', ?, 1)", (aadhaar,))
    conn.commit()
    conn.close()
    return root


def test_full_scan_and_reports(tmp_path: Path):
    proj = _create_sample_project(tmp_path / "proj")
    report = run_full_scan(proj)
    s = report.summary()
    assert s["files_scanned"] >= 2
    assert s["databases_scanned"] == 1
    assert s["logs_scanned"] == 1
    assert s["total_pii_findings"] >= 6
    assert s["total_leak_findings"] >= 3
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


def test_fastapi_endpoints(tmp_path: Path):
    proj = _create_sample_project(tmp_path / "api_proj")
    client = TestClient(app)

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_ui = client.get("/")
    assert r_ui.status_code == 200
    assert "PRIVESCAN" in r_ui.text

    r_scan = client.post("/api/scan", json={"target_path": str(proj)})
    assert r_scan.status_code == 200
    body = r_scan.json()
    assert "summary" in body
    assert body["summary"]["total_leak_findings"] >= 3

    r_pdf = client.get("/api/report/pdf", params={"target_path": str(proj)})
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF-")

    r_json = client.get("/api/report/json", params={"target_path": str(proj)})
    assert r_json.status_code == 200
    assert "compliance_score" in r_json.text
