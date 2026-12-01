"""Tests for AST taint tracking, DB/log scanning, and DPDP consent/retention checks."""

import sqlite3
from pathlib import Path

from dpdp_scanner.orchestrator import run_full_scan
from dpdp_scanner.validators import verhoeff_generate_check_digit


def test_ast_taint_tracking_catches_indirect_log_leak(tmp_path: Path):
    code = tmp_path / "service.py"
    code.write_text(
        'import logging\n'
        'logger = logging.getLogger(__name__)\n'
        'def handle_kyc(payload):\n'
        '    uid = payload["aadhaar_number"]\n'
        '    copied = uid\n'
        '    logger.info(f"KYC id={copied}")\n',
        encoding="utf-8",
    )
    report = run_full_scan(tmp_path)
    leaks = [lk for lk in report.leak_findings if lk.leak_kind == "code_log_sink" and "AADHAAR" in lk.pii_types]
    assert len(leaks) >= 1
    assert leaks[0].file_path == "service.py"
    assert leaks[0].line_number == 6
    assert "line 6" in leaks[0].fix_example


def test_compliant_repo_passes_consent_and_retention(tmp_path: Path):
    code = tmp_path / "compliant.py"
    code.write_text(
        'def register(email, consent_given):\n'
        '    # privacy_notice at /privacy-policy, grievance_officer dpo@acme.in\n'
        '    # consent_ledger stores consent_timestamp, purpose_id, notice_version\n'
        '    # retention_days = 365; purge_expired()\n'
        '    if not consent_given:\n'
        '        raise ValueError("Consent required")\n'
        '    return {"email": email}\n'
        'def withdraw_consent(user_id):\n'
        '    # hard_delete user data\n'
        '    pass\n',
        encoding="utf-8",
    )
    db_path = tmp_path / "clean.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE users (id INTEGER, email TEXT, expires_at TEXT, is_deleted INTEGER)")
    conn.execute("INSERT INTO users VALUES (1, 'user@example.in', '2027-01-01', 0)")
    conn.commit()
    conn.close()

    report = run_full_scan(tmp_path)
    assert all(g.status == "PASS" for g in report.consent_gaps)
    assert all(g.status == "PASS" for g in report.retention_gaps)
    assert report.compliance_score >= 90


def test_verhoeff_log_leak_detection(tmp_path: Path):
    aadhaar = "45678901234" + verhoeff_generate_check_digit("45678901234")
    log_file = tmp_path / "server.log"
    log_file.write_text(f"2026-12-01 ERROR failed verification aadhaar={aadhaar}\n", encoding="utf-8")
    report = run_full_scan(tmp_path)
    assert any(lk.leak_kind == "log_file_exposure" and "AADHAAR" in lk.pii_types for lk in report.leak_findings)


def test_ml_weights_manifest_and_lockfiles_skipped(tmp_path: Path):
    models_dir = tmp_path / "client" / "public" / "models"
    models_dir.mkdir(parents=True)
    (models_dir / "face_landmark_68_model-weights_manifest.json").write_text(
        '{"weights":[{"name":"conv","shape":[68],"quantization":{"min":0.4111111111111111}}]}',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text('{"integrity":"4111111111111111"}', encoding="utf-8")
    report = run_full_scan(tmp_path)
    assert report.files_scanned == 0
    assert len(report.pii_findings) == 0
