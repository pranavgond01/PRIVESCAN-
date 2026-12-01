"""Scan orchestrator combining code, database, log, data-flow, and DPDP compliance audits."""

from __future__ import annotations

from pathlib import Path

from .code_scanner import scan_codebase
from .db_log_scanner import scan_log_files, scan_sqlite_databases
from .dpdp_auditor import (
    audit_consent_gaps,
    audit_retention_gaps,
    compute_score_and_actions,
)
from .flow_mapper import build_data_flow_map
from .github_scanner import (
    clone_github_repo,
    create_temp_clone_dir,
    is_github_url,
    remove_tree_safe,
)
from .models import ScanReport


def run_full_scan(target_path: str | Path, display_target: str | None = None) -> ScanReport:
    """Execute a complete DPDP Act compliance scan on a local directory (or GitHub URL)."""
    if display_target is None and is_github_url(str(target_path)):
        return scan_target(target_path)
    root = Path(target_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {root}")

    files_scanned, code_pii, code_leaks, signals = scan_codebase(root)
    db_count, db_pii, db_inventory, orphan_notes = scan_sqlite_databases(root)
    log_count, log_pii, log_leaks, log_flow_events = scan_log_files(root)

    all_pii = code_pii + db_pii + log_pii
    all_leaks = code_leaks + log_leaks

    data_flow = build_data_flow_map(signals, db_inventory, log_flow_events)
    consent_gaps = audit_consent_gaps(signals, has_pii=bool(all_pii))
    retention_gaps = audit_retention_gaps(signals, db_inventory, orphan_notes)

    score, risk_level, actions = compute_score_and_actions(
        all_pii, all_leaks, consent_gaps, retention_gaps
    )

    return ScanReport(
        target_path=display_target or str(root),
        files_scanned=files_scanned,
        databases_scanned=db_count,
        logs_scanned=log_count,
        compliance_score=score,
        risk_level=risk_level,
        pii_findings=all_pii,
        leak_findings=all_leaks,
        data_flow=data_flow,
        consent_gaps=consent_gaps,
        retention_gaps=retention_gaps,
        db_inventory=db_inventory,
        recommended_actions=actions,
    )


def scan_target(target: str | Path) -> ScanReport:
    """Scan either a local directory path or a public GitHub repository URL."""
    target_str = str(target).strip()
    if is_github_url(target_str):
        tmp_dir = create_temp_clone_dir()
        try:
            display_url, repo_dir = clone_github_repo(target_str, tmp_dir)
            return run_full_scan(repo_dir, display_target=display_url)
        finally:
            remove_tree_safe(tmp_dir)
    return run_full_scan(target_str)
